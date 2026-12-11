import test from "node:test";
import assert from "node:assert/strict";
import {spawnSync} from "node:child_process";
import {mkdtempSync,mkdirSync,writeFileSync,existsSync,rmSync,symlinkSync,readFileSync} from "node:fs";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {bezMacInstallerScript} from "../src/macos-installer.js";
import {macosCanaryActivationCheck,macosCanaryLatchShell} from "../src/macos-canary-latch.js";
import {macosPackagedSetupShell} from "../src/macos-packaged-setup.js";

test("a canary stop latch blocks setup before its runtime lock or any client write",()=>{
 const root=mkdtempSync(join(tmpdir(),"bez-canary-latch-"));
 try{
  const base=join(root,"Library/Application Support/BezCanary");
  mkdirSync(base,{recursive:true});
  writeFileSync(join(base,"STOP.json"),JSON.stringify({schema:"bez.canary.stop.v1",leaseId:"fixture",reason:"control-contact-lost"}));
  const candidate=join(root,"candidate");
  const cli=bezMacInstallerScript("https://fixture.invalid","fixture-token").replaceAll("$HOME","$FIXTURE_USER_ROOT").replaceAll("$(uname -s)","Darwin");
  writeFileSync(candidate,cli,{mode:0o700});
  const result=spawnSync("/bin/bash",[candidate,"setup"],{encoding:"utf8",timeout:5000,env:{...process.env,FIXTURE_USER_ROOT:root}});
  assert.equal(result.status,76,result.stderr);
  assert.equal(existsSync(join(root,"Library/Application Support/BezVPN")),false,"must stop before runtime lock creates client files");
 }finally{rmSync(root,{recursive:true,force:true})}
});

test("a dangling stop marker still blocks activation",()=>{
 const root=mkdtempSync(join(tmpdir(),"bez-canary-dangling-"));
 try{
  const base=join(root,"Library/Application Support/BezCanary");mkdirSync(base,{recursive:true});
  symlinkSync(join(base,"missing"),join(base,"STOP.json"));
  const shell=macosCanaryLatchShell.replaceAll("$HOME","$FIXTURE_USER_ROOT");
  const result=spawnSync("/bin/bash",["-c",shell,"fixture","setup"],{encoding:"utf8",env:{...process.env,FIXTURE_USER_ROOT:root}});
  assert.equal(result.status,76,result.stderr);
  for(const args of [["off"],["status"],["auto-update","off"]]){
   const safe=spawnSync("/bin/bash",["-c",shell,"fixture",...args],{encoding:"utf8",env:{...process.env,FIXTURE_USER_ROOT:root}});
   assert.equal(safe.status,0,safe.stderr);
  }
 }finally{rmSync(root,{recursive:true,force:true})}
});

test("an activation boundary rechecks a stop arriving after command admission",()=>{
 const root=mkdtempSync(join(tmpdir(),"bez-canary-late-"));
 try{
  const base=join(root,"Library/Application Support/BezCanary");mkdirSync(base,{recursive:true});
  const check=macosCanaryActivationCheck.replaceAll("$HOME","$FIXTURE_USER_ROOT");
  const shell=`activate() {\n${check}\n echo activated > "$FIXTURE_USER_ROOT/activated"\n}\nprintf '{}' > "$FIXTURE_USER_ROOT/Library/Application Support/BezCanary/STOP.json"\nactivate`;
  const result=spawnSync("/bin/bash",["-c",shell],{encoding:"utf8",env:{...process.env,FIXTURE_USER_ROOT:root}});
  assert.equal(result.status,76,result.stderr);assert.equal(existsSync(join(root,"activated")),false);
 }finally{rmSync(root,{recursive:true,force:true})}
});

test("setup failure preserves restored files and backups without reloading services after watchdog stop",()=>{
 const root=mkdtempSync(join(tmpdir(),"bez-canary-rollback-"));
 try{
  const base=join(root,"Library/Application Support/BezCanary");mkdirSync(base,{recursive:true});
  writeFileSync(join(base,"STOP.json"),"{}");
  const stage=join(root,"stage");mkdirSync(stage);writeFileSync(join(stage,"file-0"),"previous config");
  const config=join(root,"config");writeFileSync(config,"candidate config");
  const restore=macosPackagedSetupShell.match(/  setup_restore\(\) \{[\s\S]*?\n  \}\n  trap/)?.[0].replace(/\n  trap$/,"");
  assert.ok(restore,"real setup rollback function must be extracted");
  const shell=`stage="$FIXTURE_USER_ROOT/stage"\npaths=("$FIXTURE_USER_ROOT/config")\nCLI_PATH="$FIXTURE_USER_ROOT/cli"\nwas_installed=1; was_xray=1; was_web=1; was_tray=1; was_global=1\nLABEL=bez; WEB_LABEL=web; TRAY_LABEL=tray; LAUNCH_DOMAIN=fixture\nlaunchctl() { echo "$*" >> "$FIXTURE_USER_ROOT/actions"; }\nwait_proxy() { echo wait >> "$FIXTURE_USER_ROOT/actions"; }\napply_proxies() { echo proxy >> "$FIXTURE_USER_ROOT/actions"; }\nread_ports() { return 0; }\n${restore.replaceAll("$HOME","$FIXTURE_USER_ROOT")}\n(exit 17)\nsetup_restore`;
  const result=spawnSync("/bin/bash",["-c",shell],{encoding:"utf8",env:{...process.env,FIXTURE_USER_ROOT:root}});
  assert.equal(result.status,17,result.stderr);
  assert.equal(readFileSync(config,"utf8"),"previous config");assert.equal(existsSync(stage),true);
  const actions=readFileSync(join(root,"actions"),"utf8");assert.equal(actions.trim().split("\n").length,3);
  assert.doesNotMatch(actions,/bootstrap|wait|proxy/);assert.match(result.stderr,/connection remains off/);
 }finally{rmSync(root,{recursive:true,force:true})}
});
