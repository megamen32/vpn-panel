import assert from "node:assert/strict";
import {execFileSync,spawnSync} from "node:child_process";
import {mkdtemp,readFile,writeFile,mkdir,rm,readdir} from "node:fs/promises";
import {join,resolve} from "node:path";
const baseline=execFileSync("git",["show","45d6d90385490c26cf5133c9e1ac006c548efc5c:scripts/reconcile-vps-registry.mjs"]);
const current=resolve("scripts/reconcile-vps-registry.mjs");
const nodes=["de","us","fi"].map(id=>({id:id+"-fixture",address:"old.invalid",port:1,sni:"old.invalid",query:{sni:"old.invalid",keep:"synthetic"},opaque:"fixture"}));
const raw=JSON.stringify({nodes:[...nodes,{id:"other",address:"untouched.invalid",port:2}],unknown:{fixture:true}});
const fleet={vpn2:{endpoint:"de-fixture",address:"de.invalid",domain:"de.invalid",vpsId:"fixture-de",clientRoute:{address:"relay.invalid",port:24443,sni:"relay.invalid"}},vusa:{endpoint:"us-fixture",address:"us.invalid",domain:"us.invalid",vpsId:"fixture-us"},finland:{endpoint:"fi-fixture",address:"fi.invalid",domain:"fi.invalid",vpsId:"fixture-fi"}};
async function run(old:boolean){
 const root=await mkdtemp("/tmp/bezvpn-registry-default-");const file=join(root,"secure.json");const prior=join(root,"prior.mjs");
 try{
    await mkdir(join(root,"deploy"));await writeFile(join(root,"deploy/vpn-fleet.json"),JSON.stringify(fleet));await writeFile(file,raw,{mode:0o600});await writeFile(prior,baseline);
    const invoke=(args:string[])=>{const r=spawnSync(process.execPath,[old?prior:current,...args],{cwd:root,timeout:10000,encoding:"utf8",env:{PATH:"/usr/bin:/bin",HOME:root,VPN_PANEL_SECURE_CONFIG:file}});assert.equal(r.status,0,r.stderr);return r.stdout};
    const dry=JSON.parse(invoke([]));delete dry.securePath;assert.equal(await readFile(file,"utf8"),raw);
    const output=invoke(["--apply"]);const dto=JSON.parse(output.split("\nupdated secure.json; backup=")[0]);delete dto.securePath;
    const entries=(await readdir(root)).filter(n=>n.includes(".bak-vps-registry-"));assert.equal(entries.length,1);
    const backup=await readFile(join(root,entries[0]),"utf8");assert.equal(backup,raw);
    return{dry,dto,bytes:await readFile(file,"utf8"),backup};
 }finally{await rm(root,{recursive:true,force:true});}
}
assert.deepEqual(await run(false),await run(true));
console.log("actual default registry prior/current dry-run and applied bytes/backup parity");
