import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, readFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { spawnSync } from "node:child_process";
import { windowsWslIntegrationPowerShell } from "../src/windows-wsl-integration.js";
import { windowsWslDiagnosticsPowerShell } from "../src/windows-wsl-status.js";
const pwsh=process.env.BEZ_PWSH || (process.platform==="win32"?"powershell.exe":"/usr/bin/pwsh");
test("WSL integration preserves user settings, rolls back exact bytes and refuses external edits", () => {
 const dir=mkdtempSync(join(tmpdir(),"bez-wsl-integration-"));
 try {
 const before="[wsl2]\r\nmemory=32GB\r\nprocessors=12\r\nautoProxy=false\r\n[experimental]\r\nsparseVhd=true\r\n";
 writeFileSync(join(dir,".wslconfig"),before);
 const script=[
 "param([string]$Root)",
 "$ErrorActionPreference='Stop';$env:USERPROFILE=$Root;$AppDir=Join-Path $Root 'app';[void][IO.Directory]::CreateDirectory($AppDir)",
 windowsWslDiagnosticsPowerShell(),windowsWslIntegrationPowerShell(),
 "function Test-BezWslUserContext {return $true}",
 "function Get-BezWslPlatform {return @{supported=$true;build=26200;version='2.3.26'}}",
 "$first=Set-BezWslIntegration $true;$enabled=Get-BezWslIntegrationState;$text=[IO.File]::ReadAllText((Join-Path $Root '.wslconfig'))",
 "$again=Set-BezWslIntegration $true;$disabled=Set-BezWslIntegration $false;$restored=[Convert]::ToBase64String([IO.File]::ReadAllBytes((Join-Path $Root '.wslconfig')))",
 "[void](Set-BezWslIntegration $true);[IO.File]::AppendAllText((Join-Path $Root '.wslconfig'),'# user edit');$conflict=$false;try{[void](Set-BezWslIntegration $false)}catch{$conflict=$true};$state=Get-BezWslIntegrationState",
 "@{first=$first;enabled=$enabled;text=$text;again=$again;disabled=$disabled;restored=$restored;conflict=$conflict;state=$state}|ConvertTo-Json -Depth 12 -Compress"
 ].join("\n");
 const path=join(dir,"fixture.ps1");writeFileSync(path,script);
 const run=spawnSync(pwsh,["-NoLogo","-NoProfile","-NonInteractive","-File",path,dir],{encoding:"utf8",timeout:90000});
 assert.ifError(run.error);
 assert.equal(run.status,0,run.stderr);const out=JSON.parse(run.stdout);
 assert.equal(out.first.changed,true);assert.equal(out.first.restartRequired,true);assert.equal(out.enabled.enabled,true);
 assert.match(out.text,/memory=32GB/);assert.match(out.text,/processors=12/);assert.match(out.text,/\[experimental\]\r?\nsparseVhd=true/);
 assert.match(out.text,/networkingMode=mirrored/);assert.match(out.text,/autoProxy=true/);assert.match(out.text,/dnsTunneling=true/);
 assert.equal(out.again.changed,false);assert.equal(Buffer.from(out.restored,"base64").toString(),before);
 assert.equal(out.conflict,true);assert.equal(out.state.status,"changed_elsewhere");
 assert.match(readFileSync(join(dir,".wslconfig"),"utf8"),/# user edit/);
 } finally {rmSync(dir,{recursive:true,force:true})}
});
test("WSL setup rejects unsupported Windows and ambiguous config without modifying them",()=>{
 const dir=mkdtempSync(join(tmpdir(),"bez-wsl-unsupported-"));
 try {
 const source=["param([string]$Root)","$ErrorActionPreference='Stop';$env:USERPROFILE=$Root;$AppDir=Join-Path $Root 'app';[void][IO.Directory]::CreateDirectory($AppDir)",windowsWslDiagnosticsPowerShell(),windowsWslIntegrationPowerShell(),
 "function Test-BezWslUserContext {return $true}","function Get-BezWslPlatform {return @{supported=$false;build=19045;version='2.3.26'}}",
 "$unsupported=$false;try{Set-BezWslIntegration $true}catch{$unsupported=$true}",
 "$duplicate=$false;try{ConvertTo-BezWslConfiguration ([string]::Join([Environment]::NewLine,@('[wsl2]','memory=8GB','[wsl2]','autoProxy=false')))}catch{$duplicate=$true}",
 "@{unsupported=$unsupported;duplicate=$duplicate;exists=(Test-Path (Join-Path $Root '.wslconfig'))}|ConvertTo-Json -Compress"].join("\n");
 const path=join(dir,"fixture.ps1");writeFileSync(path,source);const run=spawnSync(pwsh,["-NoLogo","-NoProfile","-NonInteractive","-File",path,dir],{encoding:"utf8",timeout:90000});
 assert.ifError(run.error);
 assert.equal(run.status,0,run.stderr);assert.deepEqual(JSON.parse(run.stdout),{unsupported:true,duplicate:true,exists:false});
 }finally{rmSync(dir,{recursive:true,force:true})}
});


function runWslCase(body:string) {
 const dir=mkdtempSync(join(tmpdir(),"bez-wsl-recovery-"));
 try {
 const path=join(dir,"fixture.ps1");
 writeFileSync(path,[
  "param([string]$Root)",
  "$ErrorActionPreference='Stop';$env:USERPROFILE=$Root;$AppDir=Join-Path $Root 'app';[void][IO.Directory]::CreateDirectory($AppDir)",
  windowsWslDiagnosticsPowerShell(),windowsWslIntegrationPowerShell(),
  "function Test-BezWslUserContext {return $true}",
  "function Get-BezWslPlatform {return @{supported=$true;build=26200;version='2.3.26'}}",
  "$script:ProbeCount=0;$script:Boot='01f8b71f-12e1-4ac5-8e8b-9e246434d6d1';$script:Mode='mirrored'",
  "function Get-BezWslRuntimeObservation([string]$Distribution='') {$script:ProbeCount++;return @{observed=$true;bootId=$script:Boot;mode=$script:Mode;distribution='Ubuntu'}}",
  body
 ].join("\n"));
 const result=spawnSync(pwsh,["-NoLogo","-NoProfile","-NonInteractive","-File",path,dir],{encoding:"utf8",timeout:90000});
 assert.ifError(result.error);
 assert.equal(result.status,0,result.stderr||result.stdout);
 return JSON.parse(result.stdout);
 } finally {rmSync(dir,{recursive:true,force:true})}
}

test("adopting existing mirrored WSL preserves every byte and DNS explicitly off is not reported configured",()=>{
 const out=runWslCase(String.raw`
$config=Join-Path $Root '.wslconfig'
$before=[string]::Join(([string][char]13+[char]10),@('[wsl2]','memory=32GB','processors=12','networkingMode=mirrored','autoProxy=true','[experimental]','hostAddressLoopback=true','sparseVhd=true',''))
[IO.File]::WriteAllText($config,$before)
$initial=Get-BezWslIntegrationState
$enabled=Set-BezWslIntegration $true
$after=[IO.File]::ReadAllText($config)
$disabled=Set-BezWslIntegration $false
$restored=[IO.File]::ReadAllText($config)
$noProbe=$script:ProbeCount
[IO.File]::WriteAllText($config,([string]::Join([Environment]::NewLine,@('[wsl2]','networkingMode=mirrored','autoProxy=true','dnsTunneling=false'))))
$dnsOff=Get-BezWslIntegrationState
@{initial=$initial;enabled=$enabled;disabled=$disabled;same=($before -ceq $after -and $before -ceq $restored);probes=$noProbe;dnsOff=$dnsOff}|ConvertTo-Json -Depth 10 -Compress
`);
 assert.equal(out.initial.status,"configured_elsewhere");
 assert.equal(out.enabled.changed,false);
 assert.equal(out.enabled.restartRequired,false);
 assert.equal(out.disabled.changed,false);
 assert.equal(out.same,true);
 assert.equal(out.probes,0,"adoption and routine state reads do not probe WSL");
 assert.equal(out.dnsOff.status,"off");
});

test("interrupted WSL setup can resume or cancel from the exact before snapshot without overwriting external edits",()=>{
 const out=runWslCase(String.raw`
$config=Join-Path $Root '.wslconfig'
$before=[string]::Join([Environment]::NewLine,@('[wsl2]','memory=32GB','autoProxy=false',''))
[IO.File]::WriteAllText($config,$before)
[void](Set-BezWslIntegration $true)
[IO.File]::WriteAllText($config,$before)
$script:ProbeCount=0
$pending=Get-BezWslIntegrationState
$pollProbes=$script:ProbeCount
$resumed=Set-BezWslIntegration $true
$resumedState=Get-BezWslIntegrationState
$after=[IO.File]::ReadAllText($config)
[IO.File]::WriteAllText($config,$before)
$cancelled=Set-BezWslIntegration $false
$cancelledText=[IO.File]::ReadAllText($config)
$journalGone=-not [IO.File]::Exists((Join-Path $AppDir 'wsl-integration.json'))
[void](Set-BezWslIntegration $true)
[IO.File]::AppendAllText($config,'# owner edit')
$external=Get-BezWslIntegrationState
$onBlocked=$false;$offBlocked=$false
try {[void](Set-BezWslIntegration $true)} catch {$onBlocked=$true}
try {[void](Set-BezWslIntegration $false)} catch {$offBlocked=$true}
@{pending=$pending;pollProbes=$pollProbes;resumed=$resumed;resumedState=$resumedState;after=$after;cancelled=$cancelled;same=($cancelledText -ceq $before);journalGone=$journalGone;external=$external;onBlocked=$onBlocked;offBlocked=$offBlocked;final=[IO.File]::ReadAllText($config)}|ConvertTo-Json -Depth 10 -Compress
`);
 assert.equal(out.pending.status,"pending_apply");
 assert.equal(out.pending.enabled,false);
 assert.equal(out.pending.canRestore,true);
 assert.equal(out.pollProbes,0);
 assert.equal(out.resumed.changed,true);
 assert.equal(out.resumedState.status,"configured");
 assert.match(out.after,/memory=32GB/);
 assert.match(out.after,/dnsTunneling=true/);
 assert.equal(out.cancelled.changed,false);
 assert.equal(out.cancelled.restartRequired,false);
 assert.equal(out.same,true);
 assert.equal(out.journalGone,true);
 assert.equal(out.external.status,"changed_elsewhere");
 assert.equal(out.external.canRestore,false);
 assert.equal(out.onBlocked,true);
 assert.equal(out.offBlocked,true);
 assert.match(out.final,/# owner edit/);
});

test("WSL restart warning clears only on an explicit status observation of a later mirrored VM",()=>{
 const out=runWslCase(String.raw`
$config=Join-Path $Root '.wslconfig'
[IO.File]::WriteAllText($config,('[wsl2]'+[Environment]::NewLine+'autoProxy=false'))
[void](Set-BezWslIntegration $true)
$script:ProbeCount=0
$first=Get-BezWslIntegrationState
$initialPolls=$script:ProbeCount
Confirm-BezWslRestart 'Ubuntu'
$sameBoot=Get-BezWslIntegrationState
$script:Boot='20178f0d-ae77-4918-b781-50d2c61f6981';$script:Mode='nat'
Confirm-BezWslRestart 'Ubuntu'
$wrongMode=Get-BezWslIntegrationState
$script:Mode='mirrored'
Confirm-BezWslRestart 'Ubuntu'
$restarted=Get-BezWslIntegrationState
@{first=$first;initialPolls=$initialPolls;sameBoot=$sameBoot;wrongMode=$wrongMode;restarted=$restarted;probes=$script:ProbeCount}|ConvertTo-Json -Depth 10 -Compress
`);
 assert.equal(out.first.restartRequired,true);
 assert.equal(out.initialPolls,0);
 assert.equal(out.sameBoot.restartRequired,true);
 assert.equal(out.wrongMode.restartRequired,true);
 assert.equal(out.restarted.restartRequired,false);
 assert.equal(out.probes,3);
});
