import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import { bezWindowsInstallerScript } from "../src/windows-installer.js";

const pwsh=process.env.BEZ_PWSH || (process.platform==="win32"?"powershell.exe":"/usr/bin/pwsh");
function runInstallCase(body:string) {
 const root=mkdtempSync(join(tmpdir(),"bez-install-transaction-"));
 try {
  const candidate=join(root,"candidate.ps1");
  writeFileSync(candidate,bezWindowsInstallerScript("https://example.test","new-account-token"));
  const fixture=join(root,"fixture.ps1");
  writeFileSync(fixture,[
   "param([string]$Root,[string]$Candidate)",
   "$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue'",
   "$tokens=$null;$errors=$null;$ast=[Management.Automation.Language.Parser]::ParseFile($Candidate,[ref]$tokens,[ref]$errors);if($errors.Count){throw $errors[0].Message}",
   "foreach($f in $ast.EndBlock.Statements){if($f -is [Management.Automation.Language.FunctionDefinitionAst]){. ([scriptblock]::Create($f.Extent.Text))}}",
   "$AppDir=Join-Path $Root 'app';$BinDir=Join-Path $AppDir 'bin';[void][IO.Directory]::CreateDirectory($BinDir)",
   "$CliPath=Join-Path $BinDir 'bez.ps1';$XrayBin=Join-Path $BinDir 'xray.exe';$ConfigPath=Join-Path $AppDir 'config.json';$StatePath=Join-Path $AppDir 'state';$ConnectionPath=Join-Path $AppDir 'connection';$DaemonPath=Join-Path $AppDir 'bez-daemon.ps1';$ProxyStatePath=Join-Path $AppDir 'proxy-state.json'",
   "$BaseUrl='https://example.test';$ConfigToken='new-account-token';$BezClientVersion=([regex]::Match([IO.File]::ReadAllText($Candidate),\"(?m)^[$]BezClientVersion = '([^']+)'\")).Groups[1].Value;$RunKey='fixture-run';$RunKeyName='BezVPN';$TrayRunKeyName='BezVPN-Tray';$WebRunKeyName='BezVPN-Web'",
   "$script:Running=$true;$script:Managed=$false;$script:Downloads=0;$script:Starts=0;$script:UiRestarts=0;$script:AutoChanges=0;$script:FailPath=$false;$script:FailUi=$false;$script:RunValues=@{}",
   "function Test-Windows {}",
   "function Write-Host {}",
   "function Die([string]$Message) {throw $Message}",
   "function Test-BezOwnedXray {return $script:Running}",
   "function Get-BezSmartDnsPaths {return @{Root=(Join-Path $Root 'not-installed-smart-dns')}}",
   "function Get-BezSmartDnsState {return @{state='not-installed';running=$false;installed=$false}}",
   "function Stop-BezSmartDns {}",
   "function Start-BezSmartDns {throw 'fixture did not request Smart DNS'}",
   "function Get-SystemProxySnapshot {return @{Flags=$(if($script:Managed){3}else{1});ProxyEnable=$(if($script:Managed){1}else{0});ProxyServer='127.0.0.1:28109';ProxyOverride='<local>';AutoConfigURL=''}}",
   "function Test-BezManagedProxy {return $script:Managed}",
   "function Test-BezProxyReady {return $script:Running}",
   "function Test-BezInstallXray {return $true}",
   "function Get-Xray {$script:Downloads++;[void][IO.Directory]::CreateDirectory($BinDir);[IO.File]::WriteAllText($XrayBin,'new-xray')}",
   "function Get-Config([string]$Mode,[switch]$PreferCache,[switch]$ExplicitProfile,[switch]$ConfirmCached) {[IO.File]::WriteAllText($ConfigPath,('new-config-'+$Mode))}",
   "function Start-Xray {$script:Running=$true;$script:Starts++}",
   "function Wait-Proxy {return $script:Running}",
   "function Stop-XrayProcess {$script:Running=$false}",
   "function Stop-Daemon {}",
   "function Get-BezInstallRunValue([string]$Name) {if($script:RunValues.ContainsKey($Name)){return @{exists=$true;value=$script:RunValues[$Name].value;kind=$script:RunValues[$Name].kind}};return @{exists=$false;value=$null;kind='String'}}",
   "function New-ItemProperty {param($Path,$LiteralPath,$Name,$Value,$PropertyType,[switch]$Force,$ErrorAction) if($Name -ceq $RunKeyName -and -not $script:RunValues.ContainsKey($Name)){$script:AutoChanges++};$script:RunValues[$Name]=@{value=$Value;kind=$PropertyType}}",
   "function Remove-ItemProperty {param($Path,$LiteralPath,$Name,$ErrorAction) if($Name -ceq $RunKeyName -and $script:RunValues.ContainsKey($Name)){$script:AutoChanges--};$script:RunValues.Remove($Name)}",
   "function Enable-SystemProxy {$script:Managed=$true}",
   "function Restore-SystemProxy {$script:Managed=$false}",
   "function Ensure-Tray {$script:UiRestarts++;if($script:FailUi){throw 'injected ui failure'}}",
   "function Restart-BezInstallUi {$script:UiRestarts++;$tray=(New-BezInstallRunCheckpoint|Where-Object{$_.component -ceq 'tray'}).applied;New-ItemProperty -Name $TrayRunKeyName -Value $tray -PropertyType String;if($script:FailUi){$script:FailUi=$false;throw 'injected ui failure'}}",
   "function Stop-BezInstallUi {}",
   "function Add-UserPath {if($script:FailPath){throw 'injected path failure'}}",
   "function Invoke-WebRequest {param([switch]$UseBasicParsing,$Uri,$Headers,$OutFile,$TimeoutSec,$MaximumRedirection) Copy-Item -LiteralPath $Candidate -Destination $OutFile -Force}",
   "[IO.File]::WriteAllText($CliPath,'previous-cli');[IO.File]::WriteAllText((Join-Path $BinDir 'bez.cmd'),'previous-launcher');[IO.File]::WriteAllText($XrayBin,'previous-xray');[IO.File]::WriteAllText($ConfigPath,'previous-config');[IO.File]::WriteAllText($StatePath,'mode=all');[IO.File]::WriteAllText($ConnectionPath,'local')",
   body
  ].join("\n"));
  // Bound the fixture process, not product latency: cold PowerShell on a loaded
  // test host can exceed 20s. Preserve all transactional assertions.
  const result=spawnSync(pwsh,["-NoLogo","-NoProfile","-NonInteractive","-File",fixture,root,candidate],{encoding:"utf8",timeout:90000});
  assert.ifError(result.error);
  assert.equal(result.status,0,result.stderr||result.stdout);
  return JSON.parse(result.stdout);
 } finally {rmSync(root,{recursive:true,force:true})}
}

test("install preserves Full, Local and running/off state while refreshing the account config",()=>{
 for (const running of [true,false]) {
  const out=runInstallCase(String.raw`
$script:Running=__RUNNING__
Install-Bez
@{mode=(Get-Mode);connection=(Get-BezDesiredConnection);running=$script:Running;downloads=$script:Downloads;xray=[IO.File]::ReadAllText($XrayBin);config=[IO.File]::ReadAllText($ConfigPath);starts=$script:Starts;autostart=$script:AutoChanges;ui=$script:UiRestarts}|ConvertTo-Json -Compress
`.replace("__RUNNING__",running?"$true":"$false"));
  assert.equal(out.mode,"all");
  assert.equal(out.connection,"local");
  assert.equal(out.running,running);
  assert.equal(out.downloads,0);
  assert.equal(out.xray,"previous-xray");
  assert.equal(out.config,"new-config-all","same-profile install must refresh the requested account");
  assert.equal(out.starts,running?1:0);
  assert.equal(out.autostart,0);
  assert.equal(out.ui,1);
 }
});

test("CLI publication restores the previous CLI and launcher when the final local step fails",()=>{
 const out=runInstallCase(String.raw`
$script:FailPath=$true
$failure=''
try {Install-Cli}catch{$failure=$_.Exception.Message}
@{error=$failure;cli=[IO.File]::ReadAllText($CliPath);launcher=[IO.File]::ReadAllText((Join-Path $BinDir 'bez.cmd'))}|ConvertTo-Json -Compress
`);
 assert.match(out.error,/injected path failure/);
 assert.equal(out.cli,"previous-cli");
 assert.equal(out.launcher,"previous-launcher");
});


test("failed dashboard activation restores old CLI, launcher, profile, connection and off state",()=>{
 const out=runInstallCase(String.raw`
$script:Running=$false;$script:FailUi=$true
$failure=''
try{Install-Bez}catch{$failure=$_.Exception.Message}
@{failure=$failure;cli=[IO.File]::ReadAllText($CliPath);launcher=[IO.File]::ReadAllText((Join-Path $BinDir 'bez.cmd'));config=[IO.File]::ReadAllText($ConfigPath);state=[IO.File]::ReadAllText($StatePath);connection=[IO.File]::ReadAllText($ConnectionPath);running=$script:Running;starts=$script:Starts;backups=@(Get-ChildItem -LiteralPath $AppDir -Directory -Force -Filter '*-rollback-*').Count}|ConvertTo-Json -Compress
`);
 assert.match(out.failure,/injected ui failure/);
 assert.equal(out.cli,"previous-cli");
 assert.equal(out.launcher,"previous-launcher");
 assert.equal(out.config,"previous-config");
 assert.equal(out.state,"mode=all");
 assert.equal(out.connection,"local");
 assert.equal(out.running,false);
 assert.equal(out.starts,0);
 assert.equal(out.backups,0);
});

test("fresh install uses Smart and Global after the configuration and CLI are valid",()=>{
 const out=runInstallCase(String.raw`
Remove-Item -LiteralPath $AppDir -Recurse -Force
$script:Running=$false
Install-Bez
@{mode=(Get-Mode);connection=(Get-BezDesiredConnection);running=$script:Running;managed=$script:Managed;downloads=$script:Downloads;autostart=$script:AutoChanges;ui=$script:UiRestarts}|ConvertTo-Json -Compress
`);
 assert.deepEqual(out,{mode:"smart",connection:"global",running:true,managed:true,downloads:1,autostart:1,ui:1});
});

test("invalid downloaded CLI is rejected before replacing the old CLI or launcher",()=>{
 const out=runInstallCase(String.raw`
[IO.File]::WriteAllText($Candidate,'<html>sign in</html>')
$failure=''
try{Install-Cli}catch{$failure=$_.Exception.Message}
@{failure=$failure;cli=[IO.File]::ReadAllText($CliPath);launcher=[IO.File]::ReadAllText((Join-Path $BinDir 'bez.cmd'))}|ConvertTo-Json -Compress
`);
 assert.match(out.failure,/invalid|not valid/i);
 assert.equal(out.cli,"previous-cli");
 assert.equal(out.launcher,"previous-launcher");
});

test("CLI rollback failure keeps the original backup and reports the failed recovery explicitly",()=>{
 const out=runInstallCase(String.raw`
$script:OriginalWrite=(Get-Command Write-BezInstallFile).ScriptBlock
function Write-BezInstallFile([string]$Source,[string]$Destination) {
 if($Source -match '\.cli-rollback-' -and $Destination -ceq $CliPath){throw 'injected rollback access denied'}
 & $script:OriginalWrite $Source $Destination
}
$script:FailPath=$true;$failure=''
try{Install-Cli}catch{$failure=$_.Exception.Message}
$backups=@(Get-ChildItem -LiteralPath $AppDir -Directory -Force -Filter '.cli-rollback-*')
@{failure=$failure;count=$backups.Count;saved=$(if($backups.Count){[IO.File]::ReadAllText((Join-Path $backups[0].FullName '0'))}else{''});launcher=[IO.File]::ReadAllText((Join-Path $BinDir 'bez.cmd'))}|ConvertTo-Json -Compress
`);
 assert.match(out.failure,/rollback failed; backups retained/);
 assert.match(out.failure,/injected rollback access denied/);
 assert.equal(out.count,1);
 assert.equal(out.saved,"previous-cli");
 assert.equal(out.launcher,"previous-launcher");
});

test("installer UI ownership matches only the exact installed CLI command",()=>{
 const out=runInstallCase(String.raw`
function Get-CimInstance {
 @(
  @{ProcessId=1001;CommandLine=('powershell.exe -NoProfile -File "'+$CliPath+'" web-serve')},
  @{ProcessId=1002;CommandLine=('powershell.exe -NoProfile -File "'+$CliPath+'" tray-serve')},
  @{ProcessId=1003;CommandLine=('powershell.exe -File "'+$CliPath+'.other" web-serve')},
  @{ProcessId=1004;CommandLine=('powershell.exe -File "unrelated.ps1" "'+$CliPath+'" web-serve')},
  @{ProcessId=1005;CommandLine=('powershell.exe -File "'+$CliPath+'" install')},
  @{ProcessId=$PID;CommandLine=('powershell.exe -File "'+$CliPath+'" web-serve')}
 )
}
@{ids=@(Get-BezInstallUiProcesses|ForEach-Object{$_.ProcessId})}|ConvertTo-Json -Compress
`);
 assert.deepEqual(out.ids,[1001,1002]);
});


test("failed activation restores a running Global connection with its prior config",()=>{
 const out=runInstallCase(String.raw`
$script:Managed=$true;$script:FailUi=$true
[IO.File]::WriteAllText($ProxyStatePath,(@{applied=(Get-SystemProxySnapshot)}|ConvertTo-Json -Depth 10))
[IO.File]::WriteAllText($ConnectionPath,'global')
$failure=''
try{Install-Bez}catch{$failure=$_.Exception.Message}
@{failure=$failure;cli=[IO.File]::ReadAllText($CliPath);config=[IO.File]::ReadAllText($ConfigPath);state=[IO.File]::ReadAllText($StatePath);connection=[IO.File]::ReadAllText($ConnectionPath);running=$script:Running;managed=$script:Managed;starts=$script:Starts}|ConvertTo-Json -Compress
`);
 assert.match(out.failure,/injected ui failure/);
 assert.equal(out.cli,"previous-cli");
 assert.equal(out.config,"previous-config");
 assert.equal(out.state,"mode=all");
 assert.equal(out.connection,"global");
 assert.equal(out.running,true);
 assert.equal(out.managed,true);
 assert.equal(out.starts,2);
});

test("fresh startup failure removes its new files before changing the system proxy",()=>{
 const out=runInstallCase(String.raw`
Remove-Item -LiteralPath $AppDir -Recurse -Force
$script:Running=$false
function Wait-Proxy {return $false}
$failure=''
try{Install-Bez}catch{$failure=$_.Exception.Message}
@{failure=$failure;running=$script:Running;managed=$script:Managed;cli=(Test-Path $CliPath);config=(Test-Path $ConfigPath);xray=(Test-Path $XrayBin);autostart=$script:AutoChanges;ui=$script:UiRestarts}|ConvertTo-Json -Compress
`);
 assert.match(out.failure,/new Xray process is not ready/);
 assert.equal(out.running,false);
 assert.equal(out.managed,false);
 assert.equal(out.cli,false);
 assert.equal(out.config,false);
 assert.equal(out.xray,false);
 assert.equal(out.autostart,0);
 assert.equal(out.ui,0);
});


test("fresh UI failure removes the new tray autostart as well as the connection",()=>{
 const out=runInstallCase(String.raw`
Remove-Item -LiteralPath $AppDir -Recurse -Force
$script:Running=$false;$script:FailUi=$true
$failure=''
try{Install-Bez}catch{$failure=$_.Exception.Message}
@{failure=$failure;running=$script:Running;managed=$script:Managed;cli=(Test-Path $CliPath);vpn=(Get-BezInstallRunValue $RunKeyName).exists;tray=(Get-BezInstallRunValue $TrayRunKeyName).exists}|ConvertTo-Json -Compress
`);
 assert.match(out.failure,/injected ui failure/);
 assert.equal(out.running,false);
 assert.equal(out.managed,false);
 assert.equal(out.cli,false);
 assert.equal(out.vpn,false);
 assert.equal(out.tray,false);
});

test("autostart rollback restores the prior value and preserves concurrent outside edits",()=>{
 const out=runInstallCase(String.raw`
$script:RunValues[$TrayRunKeyName]=@{value='%LOCALAPPDATA%\previous-tray.cmd';kind='ExpandString'}
$checkpoint=New-BezInstallRunCheckpoint
$tray=($checkpoint|Where-Object{$_.component -ceq 'tray'})
New-ItemProperty -Name $TrayRunKeyName -Value $tray.applied -PropertyType String
Restore-BezInstallRunCheckpoint $checkpoint -Tray
$restored=Get-BezInstallRunValue $TrayRunKeyName
New-ItemProperty -Name $TrayRunKeyName -Value 'a different app selected by the user' -PropertyType String
Restore-BezInstallRunCheckpoint $checkpoint -Tray
$outside=Get-BezInstallRunValue $TrayRunKeyName
@{restored=$restored;outside=$outside}|ConvertTo-Json -Depth 5 -Compress
`);
 assert.deepEqual(out.restored,{exists:true,value:"%LOCALAPPDATA%\\previous-tray.cmd",kind:"ExpandString"});
 assert.equal(out.outside.value,"a different app selected by the user");
});

test("Smart DNS setup selects the verified current upgrade candidate or published IEX installer",()=>{
 const out=runInstallCase(String.raw`
$staged=Get-BezSmartDnsSetupScript $Candidate
Copy-Item -LiteralPath $Candidate -Destination $CliPath -Force
$installed=Get-BezSmartDnsSetupScript ''
$outer=Join-Path $Root 'download-bootstrap.ps1'
[IO.File]::WriteAllText($outer,'Invoke-WebRequest example')
$fallback=Get-BezSmartDnsSetupScript $outer
$content=[IO.File]::ReadAllText($CliPath)
$runtime=([regex]::Match($content,"runtimeId='([0-9a-f]{24})'")).Groups[1].Value
if(-not $runtime){throw 'fixture runtime ID not found'}
[IO.File]::WriteAllText($CliPath,$content.Replace($runtime,('0'*24)))
$failure=''
try{Get-BezSmartDnsSetupScript ''|Out-Null}catch{$failure=$_.Exception.Message}
@{staged=($staged -ceq $Candidate);installed=($installed -ceq $CliPath);fallback=($fallback -ceq $CliPath);failure=$failure}|ConvertTo-Json -Compress
`);
 assert.equal(out.staged,true);
 assert.equal(out.installed,true);
 assert.equal(out.fallback,true);
 assert.match(out.failure,/No verified current installer/);
});

test("install publishes the verified CLI before refresh and restores it on refresh failure",()=>{
 for(const fail of [false,true]){
  const out=runInstallCase(String.raw`
$script:Published=$false
function Get-Config([string]$Mode,[switch]$PreferCache,[switch]$ExplicitProfile,[switch]$ConfirmCached){
 $script:Published=([IO.File]::ReadAllText($CliPath) -ceq [IO.File]::ReadAllText($Candidate))
 if(-not $script:Published){throw 'current CLI was not published before refresh'}
 if(__FAIL__){throw 'injected refresh failure'}
 [IO.File]::WriteAllText($ConfigPath,('new-config-'+$Mode))
}
$failure=''
try{Install-Bez}catch{$failure=$_.Exception.Message}
@{published=$script:Published;failure=$failure;cli=[IO.File]::ReadAllText($CliPath);matchesCandidate=([IO.File]::ReadAllText($CliPath) -ceq [IO.File]::ReadAllText($Candidate));config=[IO.File]::ReadAllText($ConfigPath)}|ConvertTo-Json -Compress
`.replace("__FAIL__",fail?"$true":"$false"));
  assert.equal(out.published,true);
  if(fail){
   assert.match(out.failure,/injected refresh failure/);
   assert.equal(out.cli,"previous-cli");
   assert.equal(out.config,"previous-config");
  }else{
   assert.equal(out.failure,"");
   assert.equal(out.matchesCandidate,true);
   assert.equal(out.config,"new-config-all");
  }
 }
});

test("failed installer UI activation restores the prior Smart DNS policy and owned Direct proxy",()=>{
 const out=runInstallCase(String.raw`
$script:FailUi=$true;$script:DnsRunning=$true;$script:Events=@();$script:Direct=0
[IO.File]::WriteAllText($ConnectionPath,'smart-dns')
[IO.File]::WriteAllText($ProxyStatePath,(@{applied=(Get-SystemProxySnapshot)}|ConvertTo-Json -Depth 10))
function Get-BezSmartDnsState {return @{running=$script:DnsRunning}}
function Stop-BezSmartDns {$script:Events+='stop-dns';$script:DnsRunning=$false}
function Start-Xray {$script:Events+='start-xray';$script:Running=$true;$script:Starts++}
function Wait-Proxy {$script:Events+='wait-proxy';return $true}
function Start-BezSmartDns {$script:Events+=('start-dns:'+([IO.File]::ReadAllText($ConfigPath)));$script:DnsRunning=$true}
function Enable-BezDirectSystemProxy {$script:Direct++;$script:Events+='direct'}
$failure=''
try{Install-Bez}catch{$failure=$_.Exception.Message}
@{failure=$failure;events=$script:Events;dns=$script:DnsRunning;direct=$script:Direct;cli=[IO.File]::ReadAllText($CliPath);config=[IO.File]::ReadAllText($ConfigPath);connection=[IO.File]::ReadAllText($ConnectionPath);running=$script:Running}|ConvertTo-Json -Depth 10 -Compress
`);
 assert.match(out.failure,/injected ui failure/);
 assert.deepEqual(out.events,["stop-dns","start-xray","wait-proxy","start-dns:new-config-all","direct","stop-dns","start-xray","wait-proxy","start-dns:previous-config","direct"]);
 assert.equal(out.dns,true);
 assert.equal(out.direct,2);
 assert.equal(out.cli,"previous-cli");
 assert.equal(out.config,"previous-config");
 assert.equal(out.connection,"smart-dns");
 assert.equal(out.running,true);
});
