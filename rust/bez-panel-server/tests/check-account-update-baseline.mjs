import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
const dep=createRequire(new URL("../../../package.json",import.meta.url));
const Fastify=dep("fastify"),{z}=dep("zod");
const src=readFileSync(new URL("../../../src/server.ts",import.meta.url),"utf8");
const schema=src.match(/^const updateUserSchema = z\.object\(\{\n[\s\S]*?^\}\);/m)?.[0];
assert.ok(schema);
const updateUserSchema=new Function("z",schema+"\nreturn updateUserSchema;")(z);
const array=src.match(/^function asArray\([^\n]*\{\n([\s\S]*?)^\}/m)?.[1];
assert.ok(array);
const asArray=new Function("value",array);
const app=Fastify(), events=[];
let fixture;
const requireRole=async(_db,_request,reply,required)=>{
  assert.equal(required,"admin");
  events.push("admin-guard");
  if(fixture.actor!=="admin") {
    reply.code(401).send({error:"unauthorized"});
    return null;
  }
  return {id:"fixture-admin",role:"admin"};
};
const updateUser=async(_db,id,body)=>{
  assert.equal(id,"fixture-account");
  events.push(["update",body]);
  if(fixture.storeError) throw new Error("fixture unavailable");
};
for(const [method,path] of [["patch","/api/admin/users/:id"],["post","/api/admin/users/:id/update"]]){
  const start='  app.'+method+'("'+path+'", async (request, reply) => {\n';
  const a=src.indexOf(start), b=src.indexOf("\n  });",a);
  assert.ok(a>=0&&b>a);
  new Function("app","requireRole","pool","z","updateUserSchema","updateUser","asArray",
    src.slice(a,b+"\n  });".length))(app,requireRole,{},z,updateUserSchema,updateUser,asArray);
}
const empty={login:undefined,displayName:undefined,password:undefined,enabled:undefined,endpointIds:[]};
try{
  const cases=[
    {label:"wrong actor before invalid body",actor:"user",method:"PATCH",data:{login:""},status:401},
    {label:"missing actor",actor:null,method:"POST",data:{},status:401},
    {label:"empty login",method:"PATCH",data:{login:""},status:500},
    {label:"empty display name",method:"POST",data:{displayName:""},status:500},
    {label:"unknown enabled",method:"PATCH",data:{enabled:"TRUE"},status:500},
    {label:"invalid endpoints",method:"PATCH",data:{endpointIds:[1]},status:500},
    {label:"empty patch and unknown role field",method:"PATCH",data:{role:"admin"},status:200,cmd:empty},
    {label:"patch string enabled ignored",method:"PATCH",data:{enabled:"true",endpointIds:"fixture-endpoint"},status:200,cmd:{...empty,endpointIds:["fixture-endpoint"]}},
    {label:"patch exact bool",method:"PATCH",data:{enabled:false,endpointIds:["a","","a"],login:" fixture ",password:""},status:200,cmd:{...empty,enabled:false,login:" fixture ",endpointIds:["a","","a"]}},
    {label:"form checkbox true",method:"POST",data:{enabled:"true",endpointIds:""},status:302,cmd:{...empty,enabled:true}},
    {label:"form unchecked default",method:"POST",data:{},status:302,cmd:{...empty,enabled:false}},
    {label:"store fails without success redirect",method:"POST",data:{enabled:"false"},storeError:true,status:500,cmd:{...empty,enabled:false}},
  ];
  for(const entry of cases){
    fixture={actor:"admin",...entry};
    const path="/api/admin/users/fixture-account"+(entry.method==="POST"?"/update":"");
    const r=await app.inject({method:entry.method,url:path,payload:entry.data});
    assert.equal(r.statusCode,entry.status,entry.label);
    assert.deepEqual(events.splice(0),entry.cmd?["admin-guard",["update",entry.cmd]]:["admin-guard"],entry.label);
    if(entry.status===200) assert.equal(r.body,'{"ok":true}');
    if(entry.status===401) assert.equal(r.body,'{"error":"unauthorized"}');
    if(entry.status===302){
      assert.equal(r.headers.location,"/admin/users/fixture-account");
      assert.equal(r.body,"");
    }else assert.equal(r.headers.location,undefined);
    console.log("PASS account update",entry.label);
  }
}finally{await app.close();}
