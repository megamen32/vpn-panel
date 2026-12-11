import test from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { bezWindowsInstallerScript } from "../src/windows-installer.js";
import { BEZ_DASHBOARD_HTML } from "../src/bez-web-ui.js";
import { macosBezWebUiPython } from "../src/macos-installer.js";

const pwsh = process.env.BEZ_PWSH || (process.platform === "win32" ? "powershell.exe" : "/usr/bin/pwsh");
const available = process.platform === "win32" || existsSync(pwsh);
function run(body: string) {
  const directory=mkdtempSync(join(tmpdir(),"bez-support-runtime-"));
  try {
    const client=join(directory,"client.ps1"), harness=join(directory,"check.ps1");
    writeFileSync(client,bezWindowsInstallerScript("https://vpn.example.test","fixture-token"));
    writeFileSync(harness,String.raw`param([string]$Client,[string]$Scratch)
$ErrorActionPreference='Stop'
$tokens=$null; $errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($Client,[ref]$tokens,[ref]$errors)
if ($errors.Count) { throw ($errors | Out-String) }
foreach ($statement in $ast.EndBlock.Statements) {
  if ($statement -is [Management.Automation.Language.FunctionDefinitionAst]) { . ([scriptblock]::Create($statement.Extent.Text)) }
}
$AppDir=Join-Path $Scratch 'User Name'; $ConfigToken='fixture-token'; $BaseUrl='https://vpn.example.test'; $BezClientVersion='1.3.0'
function Get-BezDesktopState { return @{running=$true;profile='smart';connection='global'} }
function Expect($Condition,[string]$Message) { if (-not $Condition) { throw $Message } }
$script:Requests=[Collections.Generic.List[object]]::new()
function Start-BezSupportRequest([string]$Kind,[string]$Path,$Payload,$Session=$null,$Receipt=$null) {
  $script:Requests.Add(@{kind=$Kind;path=$Path;payload=$Payload;session=$Session;receipt=$Receipt})
}
`+body+"\nWrite-Output 'SUPPORT_RUNTIME_OK'\n");
    const result=spawnSync(pwsh,["-NoLogo","-NoProfile","-NonInteractive","-File",harness,client,directory],{encoding:"utf8",timeout:15000,maxBuffer:2*1024*1024});
    assert.equal(result.status,0,result.stderr||result.stdout);
    assert.match(result.stdout,/SUPPORT_RUNTIME_OK/);
  } finally {rmSync(directory,{recursive:true,force:true})}
}

test("both desktop dashboards expose the same independent consent controls",()=>{
  for(const id of ["support-settings","support-stop","support-telemetry","support-enable"]) {
    assert.equal((BEZ_DASHBOARD_HTML.match(new RegExp('id="'+id+'"',"g"))||[]).length,1,id);
    assert.match(macosBezWebUiPython('"https://vpn.example.test"','"fixture-token"'),new RegExp('id="'+id+'"'));
  }
  assert.match(BEZ_DASHBOARD_HTML,/\/api\/support-settings/);
});

test("Windows support is off by default, local consent expires, telemetry is independent and keys stay private",{skip:!available},()=>{
  run(String.raw`
Initialize-BezSupport
Expect (-not (Get-BezSupportSettings).supportEnabled) 'support must start off'
Expect (-not (Test-BezTelemetryEnabled)) 'telemetry must start off'
Invoke-BezSupportTick
Expect ($script:Requests.Count -eq 0) 'disabled client must not call home'
foreach ($payload in @(@{shell='cmd'},@{supportEnabled='true'},@{supportEnabled=$true;telemetryEnabled=$true},@())) {
  $rejected=$false
  try { Set-BezSupportSettings $payload } catch { $rejected=$true }
  Expect $rejected 'invalid setting accepted'
}
Set-BezSupportSettings @{supportEnabled=$true}
$session=$script:SupportSession
Expect (Test-BezSupportSession $session) 'local consent missing'
Expect (-not (Test-BezTelemetryEnabled)) 'support silently enabled telemetry'
Expect ($session.key -match '^[a-f0-9]{64}$') 'device key not random 32 bytes'
Expect (-not ((Get-BezSupportSettings | ConvertTo-Json -Depth 8) -match $session.key)) 'device key exposed in UI state'
Invoke-BezSupportTick
Expect ($script:Requests.Count -eq 1 -and $script:Requests[0].kind -eq 'poll') 'support poll missing'
Expect ($script:Requests[0].payload.state.platform -eq 'windows') 'wrong platform'
$installation=Get-BezInstallationId
Expect ((Get-BezInstallationId) -eq $installation) 'installation changed'
Set-BezSupportSettings @{supportEnabled=$false}
Expect (-not (Get-BezSupportSettings).supportEnabled) 'revoke not immediate'
Expect ($script:Requests[$script:Requests.Count-1].kind -eq 'revoke') 'server revoke missing'
Set-BezSupportSettings @{telemetryEnabled=$true}
Invoke-BezSupportTick
Expect ($script:Requests[$script:Requests.Count-1].kind -eq 'status') 'telemetry missing'
Expect (-not (Get-BezSupportSettings).supportEnabled) 'telemetry enabled support'
Set-BezSupportSettings @{telemetryEnabled=$false}
Set-BezSupportSettings @{supportEnabled=$true}
Expect ($script:SupportSession.key -ne $session.key) 'support session key reused'
$script:SupportSession.expires=[DateTime]::UtcNow.AddSeconds(-1)
Expect (-not (Get-BezSupportSettings).supportEnabled) 'expired session stays active'
Expect (-not ((Get-ChildItem -LiteralPath $AppDir -File | Get-Content -Raw) -match $session.key)) 'session key persisted'
`);
});

test("Windows admits each live allowed action once and rejects stale, malformed, oversized-TTL or revoked offers",{skip:!available},()=>{
  run(String.raw`
Initialize-BezSupport
Set-BezSupportSettings @{supportEnabled=$true}
$session=$script:SupportSession
function Offer([string]$Action='profile-full',[int]$Seconds=60) {
  return [pscustomobject]@{id=[Guid]::NewGuid().ToString();action=$Action;expiresAt=[DateTime]::UtcNow.AddSeconds($Seconds).ToString('o')}
}
$offer=Offer
$accepted=Get-BezSupportOffer $session $offer
Expect ($null -ne $accepted -and $accepted.payload.action -eq 'profile' -and $accepted.payload.value -eq 'full') 'valid action rejected'
Expect ($null -eq (Get-BezSupportOffer $session $offer)) 'replayed action admitted'
Expect ($null -eq (Get-BezSupportOffer $session (Offer 'shell'))) 'shell action admitted'
Expect ($null -eq (Get-BezSupportOffer $session (Offer 'connection-vpn'))) 'unsupported action admitted'
Expect ($null -eq (Get-BezSupportOffer $session (Offer 'check' -60))) 'expired action admitted'
Expect ($null -eq (Get-BezSupportOffer $session (Offer 'check' 7200))) 'unbounded offer TTL admitted'
$bad=Offer; $bad | Add-Member -NotePropertyName command -NotePropertyValue 'bad'
Expect ($null -eq (Get-BezSupportOffer $session $bad)) 'extra field admitted'
$bad=Offer; $bad.expiresAt='not-a-date'
Expect ($null -eq (Get-BezSupportOffer $session $bad)) 'bad date admitted'
$script:SupportRunningAction=@{fixture=$true}
Expect ($null -eq (Get-BezSupportOffer $session (Offer))) 'overlapping action admitted'
$script:SupportRunningAction=$null
Set-BezSupportSettings @{supportEnabled=$false}
Expect ($null -eq (Get-BezSupportOffer $session (Offer))) 'reply after revocation admitted'
Set-BezSupportSettings @{supportEnabled=$true}
Expect ($null -eq (Get-BezSupportOffer $session (Offer))) 'previous session admitted'
`);
});

test("Windows remote dispatcher refuses shell and forwards only fixed product payloads",{skip:!available},()=>{
  run(String.raw`
Initialize-BezSupport
$script:Payloads=[Collections.Generic.List[object]]::new()
function Invoke-BezDesktopAction($Payload) { $script:Payloads.Add($Payload); return @{ok=$true} }
function Invoke-BezQuickSetup { return @{outcome='healthy'} }
Invoke-BezSupportActionCommand 'profile-full'
Expect ($script:Payloads.Count -eq 1 -and $script:Payloads[0].value -eq 'full') 'fixed payload not used'
$rejected=$false
try { Invoke-BezSupportActionCommand 'profile-full; whoami' } catch { $rejected=$true }
Expect $rejected 'untyped remote command accepted'
Expect ($script:Payloads.Count -eq 1) 'invalid action executed'
`);
});

test("Windows ignores a completed poll from a revoked session and retains unacknowledged receipts",{skip:!available},()=>{
  run(String.raw`
Initialize-BezSupport
Add-Type -AssemblyName System.Net.Http
Set-BezSupportSettings @{supportEnabled=$true}
$session=$script:SupportSession
$receipt=@{id=[Guid]::NewGuid().ToString();result='applied'}
$session.receipt=$receipt
$script:SupportNextPoll=[DateTime]::UtcNow.AddMinutes(1)
function Pending($Session,[int]$Code,$Body,$Receipt=$null) {
  $response=New-Object Net.Http.HttpResponseMessage($Code)
  $response.Content=New-Object Net.Http.StringContent(($Body|ConvertTo-Json -Compress -Depth 8))
  return @{kind='poll';session=$Session;receipt=$Receipt;request=(New-Object Net.Http.HttpRequestMessage);task=[Threading.Tasks.Task]::FromResult($response)}
}
$script:SupportNetwork=Pending $session 503 @{error='offline'} $receipt
Invoke-BezSupportTick
Expect ([Object]::ReferenceEquals($session.receipt,$receipt)) 'failed poll lost result receipt'
$script:SupportNetwork=Pending $session 200 @{request=$null} $receipt
Invoke-BezSupportTick
Expect ($null -eq $session.receipt) 'successful poll did not acknowledge receipt'
$late=Pending $session 200 @{request=@{id=[Guid]::NewGuid().ToString();action='profile-full';expiresAt=[DateTime]::UtcNow.AddSeconds(60).ToString('o')}}
Set-BezSupportSettings @{supportEnabled=$false}
$script:SupportNetwork=$late
$script:Executions=0
function Start-BezSupportAction($Session,$Offer) {$script:Executions++}
Invoke-BezSupportTick
Expect ($script:Executions -eq 0) 'delayed server reply started an action after local revoke'
`);
});
