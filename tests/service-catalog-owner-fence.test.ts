import test from "node:test";
import assert from "node:assert/strict";
import {mkdtemp,readFile,writeFile,rm,mkdir,rmdir} from "node:fs/promises";
import {tmpdir} from "node:os";
import {join,resolve} from "node:path";
import {spawnSync} from "node:child_process";
import {saveServiceCatalog,type ServiceCatalog} from "../src/service-catalog.js";
const draft: ServiceCatalog = {schemaVersion:2,description:"fixture",updatedAt:"2026-01-01T00:00:00.000Z",services:[]};
test("legacy save and restart fail closed after native fence",async()=>{
 const root=await mkdtemp(join(tmpdir(),"bezvpn-catalog-owner-"));
 try{
  const path=join(root,"draft.json");
  const saved=await saveServiceCatalog(draft,path);
  const bytes=await readFile(path);
  await writeFile(path+".native-owner","promoted", {mode:0o600,flag:"wx"});
  await assert.rejects(saveServiceCatalog({...draft,description:"stale"},path,{expectedRevision:saved.updatedAt}),/native catalog owner fence/);
  assert.deepEqual(await readFile(path),bytes);
  assert.deepEqual(await readFile(path),bytes);
 }finally{await rm(root,{recursive:true,force:true})}
});
test("in-flight owner lock prevents legacy save, and interrupted preadmission rollback allows exact old draft",async()=>{
 const root=await mkdtemp(join(tmpdir(),"bezvpn-catalog-owner-"));
 try{
  const path=join(root,"draft.json");
  const saved=await saveServiceCatalog(draft,path);
  const bytes=await readFile(path);
  await mkdir(path+".owner-lock",{mode:0o700});
  await assert.rejects(saveServiceCatalog({...draft,description:"blocked"},path,{expectedRevision:saved.updatedAt}),/catalog owner lock/);
  assert.deepEqual(await readFile(path),bytes);
  await rmdir(path+".owner-lock");
  await writeFile(path+".native-owner","interrupted");
  await assert.rejects(saveServiceCatalog(draft,path,{expectedRevision:saved.updatedAt}),/native catalog owner fence/);
  await rm(path+".native-owner");
  await saveServiceCatalog({...draft,description:"restored"},path,{expectedRevision:saved.updatedAt});
  assert.equal(JSON.parse(await readFile(path,"utf8")).description,"restored");
 }finally{await rm(root,{recursive:true,force:true})}
});

test("legacy actual server main exits before database setup while fenced",async()=>{
 const root=await mkdtemp(join(tmpdir(),"bezvpn-catalog-owner-"));
 try{
  const path=join(root,"draft.json");
  await writeFile(path+".native-owner","promoted",{mode:0o600,flag:"wx"});
  const tsx=resolve("node_modules/.bin/tsx");
  const child=spawnSync(tsx,["src/server.ts"],{encoding:"utf8",timeout:10000,env:{PATH:process.env.PATH,HOME:root,
    VPN_PANEL_SERVICE_CATALOG:path,VPN_PANEL_INFRA_CONFIG:resolve("config/infrastructure.example.json")}});
  assert.equal(child.status,1);
  assert.match(child.stderr,/native catalog owner fence/);
 }finally{await rm(root,{recursive:true,force:true})}
});
