import test from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { bezWindowsInstallerScript } from "../src/windows-installer.js";

const pwsh=process.env.BEZ_PWSH || (process.platform==="win32"?"powershell.exe":"/usr/bin/pwsh");
const available=process.platform==="win32" || existsSync(pwsh);
function profileFixture(options:{refresh?:boolean;foreignPac?:boolean;failDns?:boolean}={}) {
 const root=mkdtempSync(join(tmpdir(),"bez-profile-dns-"));
 try {
  const source=join(root,"source.ps1"),input=join(root,"input.json"),fixture=join(root,"fixture.ps1");
  writeFileSync(source,bezWindowsInstallerScript("https://example.test","fixture-token"));
  writeFileSync(input,JSON.stringify(options));
  writeFileSync(fixture,String.raw`param([string]$Source,[string]$InputFile,[string]$Scratch)
$ErrorActionPreference='Stop'
$tokens=$null;$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($Source,[ref]$tokens,[ref]$errors)
if($errors.Count){throw $errors[0].Message}
foreach($statement in $ast.EndBlock.Statements){if($statement -is [Management.Automation.Language.FunctionDefinitionAst]){. ([scriptblock]::Create($statement.Extent.Text))}}
$Fixture=Get-Content -LiteralPath $InputFile -Raw|ConvertFrom-Json
$AppDir=$Scratch;$ConfigPath=Join-Path $Scratch 'config.json';$StatePath=Join-Path $Scratch 'state';$ProxyStatePath=Join-Path $Scratch 'proxy.json'
[IO.File]::WriteAllText($ConfigPath,'previous-config')
[IO.File]::WriteAllText($StatePath,$(if($Fixture.refresh){'mode=all'}else{'mode=smart'}))
$script:Events=@();$script:DnsRunning=$true;$script:Direct=0;$script:Global=0;$script:DnsStarts=0;$script:ConfigRequests=0
$script:Snapshot=@{Flags=1;ProxyEnable=0;ProxyServer='http=127.0.0.1:28109';ProxyOverride='<local>';AutoConfigURL=''}
[IO.File]::WriteAllText($ProxyStatePath,(@{applied=$script:Snapshot.Clone()}|ConvertTo-Json -Depth 10))
if($Fixture.foreignPac){$script:Snapshot.Flags=13;$script:Snapshot.AutoConfigURL='https://external.example/proxy.pac'}
function Write-Host {}
function Test-Installed {return $true}
function Test-BezOwnedXray {return $true}
function Test-BezManagedProxy {return $false}
function Get-BezSmartDnsState {return @{running=$script:DnsRunning}}
function Get-SystemProxySnapshot {return $script:Snapshot}
function Get-Config([string]$Mode,[switch]$ExplicitProfile,[switch]$ConfirmCached){
 $script:ConfigRequests++;$script:Events+='config'
 [IO.File]::WriteAllText($ConfigPath,('new-config-'+$Mode))
}
function Stop-BezSmartDns {$script:Events+='stop-dns';$script:DnsRunning=$false}
function Start-Xray {$script:Events+='start-xray'}
function Wait-Proxy {$script:Events+='wait-proxy';return $true}
function Start-BezSmartDns {
 $script:DnsStarts++;$script:Events+=('start-dns:'+([IO.File]::ReadAllText($ConfigPath)))
 if($Fixture.failDns -and $script:DnsStarts -eq 1){throw 'injected DNS refresh failure'}
 $script:DnsRunning=$true
}
function Enable-BezDirectSystemProxy {$script:Direct++;$script:Events+='direct'}
function Enable-SystemProxy {$script:Global++;$script:Events+='global'}
function Stop-Daemon {$script:Events+='stop-daemon'}
function Stop-XrayProcess {$script:Events+='stop-xray'}
function Restore-SystemProxy {$script:Events+='restore-proxy'}
try {Set-BezProfile 'all' -Refresh:([bool]$Fixture.refresh)}catch{$caught=$_.Exception.Message}
@{events=$script:Events;config=[IO.File]::ReadAllText($ConfigPath);mode=(Get-Mode);running=$script:DnsRunning;direct=$script:Direct;global=$script:Global;requests=$script:ConfigRequests;error=$caught;snapshot=$script:Snapshot}|ConvertTo-Json -Depth 10 -Compress
`);
  const run=spawnSync(pwsh,["-NoProfile","-NonInteractive","-File",fixture,source,input,root],{encoding:"utf8",timeout:20000});
  assert.equal(run.status,0,run.stderr||run.stdout);
  return JSON.parse(run.stdout);
 } finally {rmSync(root,{recursive:true,force:true})}
}
test("Smart DNS profile change and same-profile refresh compile the current config after Xray is ready",{skip:!available},()=>{
 for(const refresh of [false,true]){
  const r=profileFixture({refresh});
  assert.equal(r.error,null);
  assert.deepEqual(r.events,["config","stop-dns","start-xray","wait-proxy","start-dns:new-config-all","direct"]);
  assert.equal(r.mode,"all");
  assert.equal(r.requests,1);
  assert.equal(r.running,true);
  assert.equal(r.global,0);
 }
});
test("Smart DNS profile refresh preserves a later foreign PAC and WPAD owner",{skip:!available},()=>{
 const r=profileFixture({foreignPac:true});
 assert.equal(r.error,null);
 assert.equal(r.direct,0);
 assert.equal(r.global,0);
 assert.equal(r.snapshot.Flags,13);
 assert.equal(r.snapshot.AutoConfigURL,"https://external.example/proxy.pac");
 assert.deepEqual(r.events,["config","stop-dns","start-xray","wait-proxy","start-dns:new-config-all"]);
 assert.equal(r.running,true);
});
test("failed Smart DNS refresh recompiles the previous config during rollback",{skip:!available},()=>{
 const r=profileFixture({failDns:true});
 assert.match(r.error,/injected DNS refresh failure/);
 assert.equal(r.config,"previous-config");
 assert.equal(r.mode,"smart");
 assert.equal(r.running,true);
 assert.equal(r.direct,1);
 assert.deepEqual(r.events,["config","stop-dns","start-xray","wait-proxy","start-dns:new-config-all","stop-dns","start-xray","wait-proxy","start-dns:previous-config","direct"]);
});
