import {z} from "zod";
import {checkSmartDnsRoute} from "../src/smart-dns-policy.ts";
const schema=z.object({check:z.string().optional(),edgeMessage:z.string().optional(),edgeError:z.string().optional()});
const cases=[null,"","check=+HTTPS%3A%2F%2Fexample.test%2Fx+&edgeMessage=%3Cunsafe%3E&edgeError=bad",
"check=%20%20","check=.","check=foo&check=bar","edgeError=x&edgeMessage=a&edgeError=y&edgeMessage=b",
"unknown=x&unknown=y&check=example.test","edgeMessage=&edgeError="];
const result=cases.map(raw=>{
 const object={};
 for(const [key,value] of new URLSearchParams(raw??"")){
  if(Object.hasOwn(object,key)){object[key]=[...Array.isArray(object[key])?object[key]:[object[key]],value];}
  else object[key]=value;
 }
 const parsed=schema.safeParse(object);
 if(!parsed.success)return {raw,error:parsed.error.message};
 const query=parsed.data;
 let check=null,error=null;
 if(query.check&&query.check.trim())try{check=checkSmartDnsRoute(query.check,{rules:[]});}catch(err){error=err.message;}
 return {raw,query,check,error};
});
process.stdout.write(JSON.stringify(result,null,2)+"\n");
