import test from "node:test";
import assert from "node:assert/strict";
import {mkdtemp,writeFile,mkdir,readFile,rm} from "node:fs/promises";
import {tmpdir} from "node:os";
import path from "node:path";
import {createHash} from "node:crypto";
import {spawnSync} from "node:child_process";
import {existsSync} from "node:fs";
import {copyDesktopInstallers} from "../scripts/desktop-installer-artifacts.mjs";
import {parseArgs,renderTemplate,verifyFile,macosNativeComponentSource} from "../scripts/build-desktop-installers.mjs";
const sha="a".repeat(40),version="1.3.0";
test("installer packaging requires HTTPS origin and pinned source",()=>{
 assert.throws(()=>parseArgs(["--platform","windows-x64","--out","out","--commit",sha,"--base-url","http://example.com"]));
 assert.throws(()=>parseArgs(["--platform","windows-x64","--out","out","--commit","main"]));
 assert.equal(renderTemplate("__BASE_URL__ __VERSION__", {BASE_URL:"https://fixture.invalid",VERSION:version}),"https://fixture.invalid 1.3.0");
});
test("all desktop packages are bound to exact release bytes and source before publication",async()=>{
 const root=await mkdtemp(path.join(tmpdir(),"bez-packages-"));const source=path.join(root,"source");const target=path.join(root,"target");
 try{
  await mkdir(path.join(source,version),{recursive:true});
  const platforms=["macos-arm64","macos-x64","windows-arm64","windows-x64"];
  for(const platform of platforms){
   const file="Bez-"+version+"-"+platform+(platform.startsWith("macos")?".pkg":".exe"),bytes=Buffer.from("fixture "+platform);
   await writeFile(path.join(source,version,file),bytes);
   await writeFile(path.join(source,version,file+".json"),JSON.stringify({schema:"bez.desktop.installer.v1",sourceCommit:sha,platform,version,file,size:bytes.length,sha256:createHash("sha256").update(bytes).digest("hex"),signing:"unsigned"}));
  }
  assert.deepEqual(await copyDesktopInstallers(source,target,{commit:sha,version}),platforms.sort());
  await assert.rejects(copyDesktopInstallers(source,path.join(root,"wrong-source"),{commit:"b".repeat(40),version}),/source receipt/);
  const windows=path.join(source,version,"Bez-1.3.0-windows-x64.exe");await writeFile(windows,"tampered");
  await assert.rejects(copyDesktopInstallers(source,path.join(root,"tampered"),{commit:sha,version}),/hash mismatch/);
  await assert.rejects(verifyFile(windows,"0".repeat(64)),/SHA-256 mismatch/);
 }finally{await rm(root,{recursive:true,force:true})}
});

test("Windows setup form parses as PowerShell without executing setup", {skip:!process.env.BEZ_PWSH && process.platform!=="win32"},async()=>{
 const dir=await mkdtemp(path.join(tmpdir(),"bez-setup-parser-"));
 try{
  const harness=path.join(dir,"parse.ps1");
  await writeFile(harness, "param([string]$Source)\n$tokens=$null;$errors=$null;[void][Management.Automation.Language.Parser]::ParseFile($Source,[ref]$tokens,[ref]$errors);if($errors.Count){$errors|ForEach-Object {$_.Message};exit 1}");
  const result=spawnSync(process.env.BEZ_PWSH||"powershell.exe",["-NoLogo","-NoProfile","-NonInteractive","-File",harness,path.resolve("scripts/desktop/bez-setup.ps1.in")],{encoding:"utf8",timeout:10000});
  assert.equal(result.status,0,result.stdout+result.stderr);
 }finally{await rm(dir,{recursive:true,force:true})}
});

import {bezMacInstallerScript} from "../src/macos-installer.js";
import {macNetworkTool} from "../src/macos-network-services.js";
import {macosSmartDnsPreferences} from "../src/macos-smart-dns.js";
import {macosNetworkControlSwift} from "../src/macos-network-control.js";

test("packaged Swift sources match the exact generated CLI heredoc bytes", () => {
  const cli=bezMacInstallerScript("https://fixture.invalid","fixture-token");
  const entries=[
    ["network-services","BEZ_SERVICE_SWIFT",macNetworkTool],
    ["smart-dns-preferences","BEZ_SMART_DNS_SWIFT",macosSmartDnsPreferences],
    ["bez-network-control","BEZ_NETWORK_CONTROL_SWIFT",macosNetworkControlSwift],
  ];
  for(const [name,marker,source] of entries){
    const start=cli.indexOf("<<'"+marker+"'\n");
    assert.ok(start>=0,"missing generated heredoc "+marker);
    const bodyStart=start+("<<'"+marker+"'\n").length;
    const end=cli.indexOf("\n"+marker+"\n",bodyStart);
    assert.ok(end>bodyStart,"missing heredoc terminator "+marker);
    const staged=cli.slice(bodyStart,end)+"\n";
    assert.equal(macosNativeComponentSource(name,source),staged,name);
  }
  assert.throws(()=>macosNativeComponentSource("unknown",""),/Unknown/);
});
