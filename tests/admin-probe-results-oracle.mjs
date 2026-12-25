// Exact file projection of the legacy handler, synthetic directory only.
import assert from "node:assert/strict";
import {readdir,readFile} from "node:fs/promises";
import path from "node:path";
const dir=process.argv[2];
assert.ok(dir.startsWith("/var/tmp/bez-catalog-http-")&&dir.endsWith("/vpn-testing/results"));
async function read(query){
 const q=Object.fromEntries(new URLSearchParams(query)), nodeFilter=q.node,limit=parseInt(q.limit||"50");
 const jsonFiles=(await readdir(dir)).filter(f=>f.endsWith(".json")).filter(f=>!nodeFilter||f.includes(`-${nodeFilter}-`));
 const rows=[];
 for(const file of jsonFiles){
  try{const parsed=JSON.parse(await readFile(path.join(dir,file),"utf8"));parsed._filename=file;parsed._sortTime=Date.parse(String(parsed.timestamp||""))||0;rows.push(parsed);}catch{}
 }
 rows.sort((a,b)=>Number(b._sortTime||0)-Number(a._sortTime||0));
 const limited=rows.slice(0,limit);for(const row of limited)delete row._sortTime;
 return {results:limited,total:rows.length};
}
const cases=["","node=mac","node=linux","node=missing","limit=1","limit=-1","limit=0x2","limit=1junk","limit=invalid"];
const results=[];for(const query of cases)results.push([query,await read(query)]);
console.log(JSON.stringify(results));
