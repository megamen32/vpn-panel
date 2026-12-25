import {readFile,writeFile} from "node:fs/promises";
import ts from "typescript";import {z} from "zod";
const src=await readFile(new URL("../../../src/server.ts",import.meta.url),"utf8");
const marker='app.post("/api/admin/users/:id/happ/settings", async (request, reply) => {';
const begin=src.indexOf(marker)+marker.length,end=src.indexOf("\n  });",begin);
if(begin<marker.length||end<=begin)throw Error("legacy marker");
const js=ts.transpileModule("const handler=async(request,reply)=>{"+src.slice(begin,end)+"};",{compilerOptions:{target:ts.ScriptTarget.ES2022}}).outputText;
const factory=new Function("requireRole","pool","z","getHappInstall","updateHappSettings",js+"\nreturn handler;");
const old={untouched:"keep",flag:false,nested:{a:1},number:4};
const cases=[];
for(const body of [{happ_flag:"true",happ_hidden:"false",happ_upper:"TRUE",happ_empty:"",happ_number:9,happ_array:["true","false"],happ_null:null,noPrefix:"ignored"},{happ_flag:true,happ_empty_key:"",happ_:"value"},{unprefixed:"ignored"}]){
 const trace=[];let code=200,location="",changed;
 const reply={code(n){code=n;return this},send(v){throw Error("unexpected send "+JSON.stringify(v))},redirect(v){code=302;location=v;return this}};
 const handler=factory(async(_p,_r,_reply,role)=>{trace.push("admin:"+role);return {role:"admin"}},{},z,async(_p,id)=>{trace.push("read:"+id);return {happ_settings:old}},async(_p,id,value)=>{trace.push("write:"+id);changed=value});
 await handler({params:{id:"7"},body},reply);
 if(JSON.stringify(trace)!==JSON.stringify(["admin:admin","read:7","write:7"])||code!==302||location!=="/admin/users/7")throw Error("legacy contract changed");
 cases.push({old,body,expected:changed});
}
await writeFile(new URL("./happ-settings-local-oracle.json",import.meta.url),JSON.stringify(cases)+"\n");
