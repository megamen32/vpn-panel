import {readFileSync} from "node:fs";
import ts from "typescript";
import vm from "node:vm";
import path from "node:path";
const repo = new URL("../../../../../", import.meta.url);
const source = readFileSync(new URL("src/server.ts", repo), "utf8");
const begin = source.indexOf("async function loadAdminTestHttpChecks");
const end = source.indexOf("function formScalar", begin);
if (begin < 0 || end < 0) throw new Error("legacy source boundary changed");
const compiled = ts.transpileModule(source.slice(begin,end),{
  compilerOptions:{target:ts.ScriptTarget.ES2022}
}).outputText;
const cases = [
 {plan:{httpChecks:[{id:"check-a",label:"Check A",url:"https://fixture.invalid",group:"web",enabled:false,ignored:"x"}],testTargets:[
  {id:"local",label:"Local",runner:"ssh",sshHost:"fixture.invalid",sshPort:22,mode:"native",engine:"xray",enabled:true,password:"ignored"},
  {id:"disabled",label:"Disabled",runner:"android-adb",sshHost:"ignored.invalid",sshPort:1,mode:"android",engine:"singbox",enabled:false}
 ]},targets:["local","local"]},
 {plan:{httpChecks:[],testTargets:[]},targets:[]},
 {plan:{httpChecks:[],testTargets:[]},targets:["missing"]},
 {plan:{httpChecks:[{id:"a",label:"A",url:"",group:"",enabled:1}],testTargets:[{id:"x",label:"X",runner:"ssh",sshHost:"",sshPort:65536,mode:"docker",engine:"singbox",enabled:"false"}]},targets:["x"]},
 {plan:{httpChecks:[],testTargets:[]}},
 {plan:{httpChecks:[],testTargets:[{id:"x",label:"X",runner:"unknown",sshHost:"",sshPort:22,mode:"docker",engine:"singbox"}]},targets:["x"]},
 {plan:{httpChecks:[{id:"x",label:"X",group:"web"}],testTargets:[]}},
 {plan:{httpChecks:[],testTargets:[{id:"x",label:"X",runner:"ssh",sshHost:"",sshPort:1.5,mode:"docker",engine:"singbox"}]}},
 {plan:{httpChecks:null,testTargets:[]}},
];
const out=[];
for(const fixture of cases){
 const sandbox={path,process:{cwd:()=>"/fixture"},readFile:async()=>JSON.stringify(fixture.plan)};
 vm.createContext(sandbox); vm.runInContext(compiled,sandbox);
 let expected;
 try {
  const httpChecks=await sandbox.loadAdminTestHttpChecks();
  const testTargets=await sandbox.loadAdminTestTargets();
  const error=await sandbox.validateAdminTestTargets(fixture.targets);
  expected={httpChecks,testTargets,error};
 } catch {expected={invalid:true}}
 out.push({fixture,expected});
}
console.log(JSON.stringify(out,null,2));
