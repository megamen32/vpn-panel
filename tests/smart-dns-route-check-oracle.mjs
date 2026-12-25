import {checkSmartDnsRoute} from "../src/smart-dns-policy.ts";
import { z } from "zod";
const rule=(id,text,match,through,conditions)=>({id,text,match,through,conditions});
const all=["externalDns","internalDns","vpn"];
const cases=[
 ["empty"," HTTPS://Example.TEST.:443/path?q=1 ",[]],
 ["exact-over-suffix","https://api.example.test/x",[
  rule("suffix","example.test","suffix",["vpn2"],all),
  rule("exact","api.example.test","exact",["direct"],all)]],
 ["tie-first","api.example.test",[
  rule("first","api.example.test","exact",["vusa"],all),
  rule("second","api.example.test","exact",["direct"],all)]],
 ["internal-only","a.example.test",[rule("ordinary","example.test","suffix",["vpn2"],["internalDns"])]],
 ["openai-internal","a.example.test",[rule("openai-us:fixture","example.test","suffix",["vpn2"],["internalDns"])]],
 ["external-vusa","a.example.test",[
  rule("vpn","example.test","suffix",["direct"],["vpn"]),
  rule("local","example.test","suffix",["vpn2"],["internalDns"]),
  rule("external","example.test","suffix",["vusa","vpn2"],["externalDns"])]],
 ["geo-ordered","other.test",[
  rule("geo1","geoip:ru","set",["direct"],["vpn"]),
  rule("geo2","geosite:cn","set",["vpn2"],["vpn"])]],
 ["ipv6","https://[::1]:444/path",[]],
 ["unicode","https://bücher.example/a",[]],
 ["invalid-fallback","bad host/path",[]],
 ["no-dns","ftp://host.test:21/file",[]],
 ["empty-input","  ",[]],
 ["dots",".",[]],
 ["opaque-url","mailto://",[]],
 ["nested-suffix","a.b.example.test",[
  rule("wide","example.test","suffix",["vpn2"],["externalDns"]),
  rule("near","b.example.test","suffix",["direct"],["externalDns"])]],
 ["scope-order","a.example.test",[
  rule("vpn","a.example.test","exact",["vusa"],["vpn"]),
  rule("local","example.test","suffix",["direct"],["internalDns"])]],
];
const results=cases.map(([id,input,rules])=>{
 try{return {id,input,rules,result:checkSmartDnsRoute(input,{rules})};}
 catch(error){return {id,input,rules,error:error.message};}
});
const schema=z.object({url:z.string().min(1)});
const validation=[{}, {url:""}, {url:["a","b"]}, {url:"abc",ignored:"x"}].map(value=>{
 const parsed=schema.safeParse(value);
 return {value,...(parsed.success?{result:parsed.data}:{error:parsed.error.message})};
});
process.stdout.write(JSON.stringify({cases:results,validation},null,2)+"\n");
