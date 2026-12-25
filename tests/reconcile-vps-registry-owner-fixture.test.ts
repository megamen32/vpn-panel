import {fileURLToPath} from "node:url";
import test from "node:test";import assert from "node:assert/strict";
import {mkdtemp,mkdir,writeFile,readFile,rm,stat,readdir} from "node:fs/promises";
import {join,resolve} from "node:path";import {spawnSync} from "node:child_process";import {createHash} from "node:crypto";
const script=resolve(new URL("../scripts/reconcile-vps-registry.mjs",import.meta.url).pathname);
const raw=String.raw`{"foreign":{"n":123456789012345678901},"nodes":[{"id":"de-fixture","address":"old.invalid","port":24001,"sni":"old.invalid","query":{"sni":"old.invalid","unknown":1.2300e+4},"private":"fixture-only\u0031"},{"id":"us-fixture","address":"old.invalid","port":24001,"sni":"old.invalid","query":{}},{"id":"fi-fixture","address":"old.invalid","port":24001,"sni":"old.invalid"},{"id":"unrelated","address":"untouched.invalid","port":1,"opaque":{"n":123456789012345678901}}]}`;
const fleet={vpn2:{endpoint:"de-fixture",address:"direct.invalid",domain:"de.invalid",vpsId:"fixture-de",clientRoute:{address:"relay.invalid",port:24443,sni:"relay.invalid"}},
 vusa:{endpoint:"us-fixture",address:"us.invalid",domain:"us.invalid",vpsId:"fixture-us",transport:{port:24444,sni:"us.invalid"}},
 finland:{endpoint:"fi-fixture",address:"fi.invalid",domain:"fi.invalid",vpsId:"fixture-fi",transport:{port:24445,sni:"fi.invalid"}}};
const sha=(v:string|Buffer)=>createHash("sha256").update(v).digest("hex");
async function fixture(fn:(root:string,file:string)=>Promise<void>){const root=await mkdtemp("/tmp/bezvpn-legacy-fence-");const file=join(root,"secure.json");try{await mkdir(join(root,"deploy"));await writeFile(join(root,"deploy/vpn-fleet.json"),JSON.stringify(fleet));await writeFile(file,raw,{mode:0o600});await fn(root,file);}finally{await rm(root,{recursive:true,force:true});}}
function run(root:string,file:string,args:string[]){const loader=process.env.BEZ_LEGACY_BRIDGE_TSX||fileURLToPath(new URL("../node_modules/tsx/dist/loader.mjs",import.meta.url));
 return spawnSync(process.execPath,["--import",loader,script,...args],{cwd:root,timeout:10000,encoding:"utf8",env:{PATH:"/usr/bin:/bin",HOME:root,VPN_PANEL_SECURE_CONFIG:file,VPN_PANEL_LEGACY_SECURE_FIXTURE:"1",...(process.env.BEZ_REGISTRY_FIXTURE_PLANNER?{VPN_PANEL_VPS_RECONCILE_PLANNER:process.env.BEZ_REGISTRY_FIXTURE_PLANNER}:{})}});}
test("actual registry operator fixture cannot bypass native marker",{skip:process.platform!=="linux"},async()=>fixture(async(root,file)=>{
 await writeFile(join(root,".secure.native-owner"),"unknown",{mode:0o600});
 const result=run(root,file,["--apply"]);assert.notEqual(result.status,0);assert.equal(await readFile(file,"utf8"),raw);
 assert.ok(!(await readdir(root)).some(n=>n.includes("bak-vps-registry")));
}));
test("fixture registry dry-run, protected exact backup, apply/no-op and guarded rollback",{skip:process.platform!=="linux"},async()=>fixture(async(root,file)=>{
 const dry=run(root,file,[]);assert.equal(dry.status,0,dry.stderr);assert.equal(await readFile(file,"utf8"),raw);
 assert.ok(!(await readdir(root)).some(n=>n.startsWith(".secure.legacy-backup-")));
 const applied=run(root,file,["--apply"]);assert.equal(applied.status,0,applied.stderr);
 const post=await readFile(file,"utf8");assert.notEqual(post,raw);const parsed=JSON.parse(post);
 assert.equal(parsed.nodes[0].address,"relay.invalid");assert.equal(parsed.nodes[0].port,24443);assert.equal(parsed.nodes[0].query.sni,"relay.invalid");assert.equal(parsed.nodes[1].port,24444);assert.equal(parsed.nodes[2].query.sni,"fi.invalid");
 assert.ok(post.includes('"foreign":{"n":123456789012345678901}'));assert.ok(post.includes('"unknown":1.2300e+4'));assert.ok(post.includes(String.raw`"private":"fixture-only\u0031"`));assert.ok(post.includes('{"id":"unrelated","address":"untouched.invalid","port":1,"opaque":{"n":123456789012345678901}}'));
 const backup=join(root,".secure.legacy-backup-"+sha(raw));assert.equal(await readFile(backup,"utf8"),raw);assert.equal((await stat(backup)).mode&0o077,0);
 const ino=(await stat(file)).ino;assert.equal(run(root,file,["--apply"]).status,0);assert.equal((await stat(file)).ino,ino);
 const drift=post.replace('"foreign":','"external":');await writeFile(file,drift);
 const rollback="--fixture-rollback="+sha(raw)+","+sha(post);
 assert.notEqual(run(root,file,[rollback]).status,0);assert.equal(await readFile(file,"utf8"),drift);
 await writeFile(file,post);const restored=run(root,file,[rollback]);assert.equal(restored.status,0,restored.stderr);assert.equal(await readFile(file,"utf8"),raw);
 assert.equal(await readFile(backup,"utf8"),raw);
}));
test("unknown backup and duplicate node identities are held; fixture cannot restart a service",{skip:process.platform!=="linux"},async()=>fixture(async(root,file)=>{
 const fake=join(root,"systemctl");await writeFile(fake,"#!/bin/sh\necho invoked > "+join(root,"invoked")+"\nexit 99\n",{mode:0o700});
 const loader=process.env.BEZ_LEGACY_BRIDGE_TSX||fileURLToPath(new URL("../node_modules/tsx/dist/loader.mjs",import.meta.url));
 const restart=spawnSync(process.execPath,["--import",loader,script,"--apply","--restart"],{cwd:root,timeout:10000,encoding:"utf8",
    env:{PATH:root,HOME:root,VPN_PANEL_SECURE_CONFIG:file,VPN_PANEL_LEGACY_SECURE_FIXTURE:"1"}});
 assert.notEqual(restart.status,0);assert.ok(restart.stderr.includes("fixture owner rejects service restart"));assert.ok(!(await readdir(root)).includes("invoked"));assert.equal(await readFile(file,"utf8"),raw);
 const duplicate=raw.replace('"id":"us-fixture"','"id":"de-fixture"');await writeFile(file,duplicate);
 assert.notEqual(run(root,file,["--apply"]).status,0);assert.equal(await readFile(file,"utf8"),duplicate);
 await writeFile(file,raw);const backup=join(root,".secure.legacy-backup-"+sha(raw));await writeFile(backup,"unknown backup",{mode:0o600});
 assert.notEqual(run(root,file,["--apply"]).status,0);assert.equal(await readFile(file,"utf8"),raw);
 assert.equal(await readFile(backup,"utf8"),"unknown backup");assert.ok((await readdir(root)).includes(".secure.legacy-lease"));
}));
