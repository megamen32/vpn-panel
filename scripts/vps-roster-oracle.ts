import ts from 'typescript';
import assert from 'node:assert/strict';
import {readFileSync,mkdtempSync,writeFileSync,rmSync} from 'node:fs';
import {join,resolve} from 'node:path';import {tmpdir} from 'node:os';
import {createHash} from 'node:crypto';
process.env.VPN_PANEL_INFRA_CONFIG=resolve('config/infrastructure.example.json');
const {loadSecureConfig}=await import('../src/secure-config.js');
const src=readFileSync(new URL('../src/server.ts',import.meta.url),'utf8');
const sf=ts.createSourceFile('server.ts',src,ts.ScriptTarget.Latest,true);
function one(p:(n:ts.Node)=>boolean){const out:ts.Node[]=[];function go(n:ts.Node){if(p(n))out.push(n);ts.forEachChild(n,go)}go(sf);assert.equal(out.length,1);return out[0]}
const migrate=one(n=>ts.isIfStatement(n)&&n.expression.getText(sf)==='secure.vps_list.length === 0 && secure.vps.host');
const roster=one(n=>ts.isVariableDeclaration(n)&&ts.isIdentifier(n.name)&&n.name.text==='allVpsFull');
const vpsConfig=one(n=>ts.isFunctionDeclaration(n)&&n.name?.text==='vpsConfig');
const js=ts.transpileModule(vpsConfig.getText(sf)+'\nasync function run(){'+migrate.getText(sf)+'\nconst '+roster.getText(sf)+';return {rows:allVpsFull,select:(id)=>{const vps=vpsConfig(secure,id);return {known:!!vps,active:vps?(id||secure.vps_list[0]?.id):id??null}}};}',{compilerOptions:{target:ts.ScriptTarget.ES2022}}).outputText;
const fixtureRunner=new Function('secure','saveSecureConfig','secureConfigPath','console',js+'\nreturn run;');
const sentinel='FIXTURE_ONLY_SECRET_NOT_IN_ROSTER';
const row=(id:string,host:string,label:string,extra:Record<string,unknown>={})=>({id,host,label,password:sentinel,private_key:sentinel,passphrase:sentinel,...extra});
const cases=[{name:'empty',nativeAllowed:true,input:{nodes:[]}},
 {name:'explicit-order-defaults',nativeAllowed:true,input:{nodes:[],vps_list:[row('edge-b','second.example.invalid','B <&>'),row('edge-a','first.example.invalid','',{port:'2202',username:'ops'})]}},
 {name:'legacy-migration',nativeAllowed:true,input:{nodes:[],vps:{host:'Legacy.Example.invalid',label:'',password:sentinel}}},
 {name:'legacy-ipv6',nativeAllowed:true,input:{nodes:[],vps:{host:'2001:db8::1',port:2222,username:'ops',private_key:sentinel}}},
 {name:'explicit-wins',nativeAllowed:true,input:{nodes:[],vps:{host:'legacy.invalid'},vps_list:[row('edge-z','z.example.invalid','Z')]}},
 {name:'duplicate',nativeAllowed:false,input:{nodes:[],vps_list:[row('edge-a','a.invalid','A'),row('edge-a','b.invalid','B')]}},
 {name:'unsafe-host',nativeAllowed:false,input:{nodes:[],vps_list:[row('edge-a','host\ncommand','A')]}},
 {name:'unsafe-id',nativeAllowed:false,input:{nodes:[],vps_list:[row('a/b','a.invalid','A')]}},
 {name:'unsafe-user',nativeAllowed:false,input:{nodes:[],vps_list:[row('edge-a','a.invalid','A',{username:'user;command'})]}},
 {name:'noncanonical-port',nativeAllowed:false,input:{nodes:[],vps_list:[row('edge-a','a.invalid','A',{port:'022'})]}},
 {name:'port-out-of-range',nativeAllowed:false,input:{nodes:[],vps_list:[row('edge-a','a.invalid','A',{port:65536})]}}];
const lab=mkdtempSync(join(tmpdir(),'bez-vps-roster-oracle-'));
try{const results=[];for(const c of cases){const path=join(lab,'secure.json');const raw=JSON.stringify(c.input);writeFileSync(path,raw,{mode:0o600});const secure=await loadSecureConfig(path);let saves=0;const actual=await fixtureRunner(secure,async()=>{saves++},path,{log(){}})();assert(!JSON.stringify(actual.rows).includes(sentinel));assert(actual.rows.every((r:any)=>Object.keys(r).length===5));const queries=[null,'',actual.rows[0]?.id??'unknown','unknown'];results.push({...c,sha256:createHash('sha256').update(raw).digest('hex'),expected:actual.rows,saves,selection:queries.map(q=>({query:q,expected:actual.select(q??undefined)}))});}
 assert.deepEqual(results.find(r=>r.name==='explicit-order-defaults')!.expected.map((x:any)=>x.id),['edge-b','edge-a']);assert.equal(results.find(r=>r.name==='legacy-migration')!.saves,1);assert.equal(results.find(r=>r.name==='legacy-migration')!.expected[0].label,'VPS');console.log(JSON.stringify(results));
}finally{rmSync(lab,{recursive:true,force:true})}
