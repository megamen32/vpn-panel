import {readFileSync} from "node:fs";
import assert from "node:assert/strict";
import {fetchGeoAutoStatus,geoAutoDisplay} from "../src/geo-auto-status.js";
const [file,mode]=process.argv.slice(2);
const raw=readFileSync(file,"utf8");
const fake=((url:unknown,init:RequestInit|undefined)=>{
 assert.equal(String(url),"http://127.0.0.1:21181/status");assert.equal(init?.method,"GET");
 if(mode==="unreachable")throw Error("synthetic transport unavailable");
 if(mode==="timeout")return new Promise((_,reject)=>init!.signal!.addEventListener("abort",()=>reject(Object.assign(Error("synthetic timeout"),{name:"AbortError"})),{once:true}));
 const statuses:Record<string,number>={"404":404,"503":503,"redirect":302};
 return Promise.resolve(new Response(mode==="success"?raw:mode==="bad-json"?"not json":"",{status:statuses[mode]??200}));
}) as typeof fetch;
console.log(JSON.stringify(geoAutoDisplay(await fetchGeoAutoStatus(fake,mode==="timeout"?5:1500))));
