import test from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { bezWindowsInstallerScript } from "../src/windows-installer.js";

const pwsh = process.env.BEZ_PWSH || (process.platform === "win32" ? "powershell.exe" : "/usr/bin/pwsh");
const available = process.platform === "win32" || existsSync(pwsh);
const bootstrap = bezWindowsInstallerScript("https://vpn.example.com", "runtime-fixture-token");

/** Load actual generated functions, never bootstrap, registry changes or listeners. */
function runPowerShell(body: string, input: unknown = {}): any {
  const directory = mkdtempSync(join(tmpdir(), "bez-windows-runtime-"));
  try {
    const client = join(directory, "bez.ps1");
    const harness = join(directory, "harness.ps1");
    const inputPath = join(directory, "input.json");
    writeFileSync(client, bootstrap);
    writeFileSync(inputPath, JSON.stringify(input));
    writeFileSync(harness, String.raw`param([string]$Bootstrap,[string]$InputPath,[string]$Scratch)
$ErrorActionPreference='Stop'
[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)
$tokens=$null; $parseErrors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($Bootstrap,[ref]$tokens,[ref]$parseErrors)
if ($parseErrors.Count) { throw 'generated client must parse before runtime checks' }
foreach ($statement in $ast.EndBlock.Statements) {
  if ($statement -is [Management.Automation.Language.FunctionDefinitionAst]) {
    . ([scriptblock]::Create($statement.Extent.Text))
  } elseif ($statement -is [Management.Automation.Language.AssignmentStatementAst] -and
            $statement.Left -is [Management.Automation.Language.VariableExpressionAst] -and
            $statement.Left.VariablePath.UserPath -in @('BezDesktopContract','BezHostsPolicy','BezClientVersion','BezWindowsProxyPorts')) {
    . ([scriptblock]::Create($statement.Extent.Text))
  }
}
$Fixture=Get-Content -LiteralPath $InputPath -Raw | ConvertFrom-Json
$ProxyStatePath=Join-Path $Scratch 'proxy-state.json'
function Get-BezSmartDnsPaths {return @{Root=(Join-Path $Scratch 'not-installed-smart-dns')}}
function Get-BezSmartDnsState {return @{state='not-installed';running=$false;installed=$false}}
function Stop-BezSmartDns {}
function Start-BezSmartDns {throw 'fixture did not request Smart DNS'}
function Emit-Result($Value) { Write-Output ('BEZ_RUNTIME_RESULT=' + ($Value | ConvertTo-Json -Depth 40 -Compress)) }
` + body);
    const result = spawnSync(pwsh, ["-NoLogo", "-NoProfile", "-NonInteractive", "-File", harness, client, inputPath, directory], {
      encoding: "utf8", timeout: 30_000, maxBuffer: 2 * 1024 * 1024,
    });
    assert.equal(result.status, 0, result.stderr || result.stdout);
    const line = result.stdout.split(/\r?\n/).find(row => row.startsWith("BEZ_RUNTIME_RESULT="));
    assert.ok(line, result.stdout);
    return JSON.parse(line.slice("BEZ_RUNTIME_RESULT=".length));
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
}

const httpHarness = String.raw`
$WebPort=28110; $script:WebCsrf='fresh-session'
$script:Replies=[Collections.Generic.List[object]]::new()
$script:Executed=[Collections.Generic.List[object]]::new()
$script:StateReads=0
function Get-BezDesktopState {
  $script:StateReads++
  return @{
    running=$true; connection='local'
    capabilities=@{
      profiles=@('smart','full');connections=@('off','local','global');transports=@()
      actions=@('profile','connection','update','upgrade','check','route-check','hosts-target','off')
    }
    endpoint=@{candidates=@()};hosts=@{targets=@(@{id='fin';label='Finland'});groups=@()}
  }
}
function Invoke-BezDesktopAction($Payload) {
  $script:Executed.Add($Payload)
  return @{ok=$true;detail='fixture action'}
}
function Send-BezJson($Stream,[int]$Code,$Object) {
  $script:Replies.Add(@{status=$Code;body=$Object})
}
$results=[Collections.Generic.List[object]]::new()
foreach ($case in $Fixture) {
  $script:Replies.Clear();$script:Executed.Clear();$script:StateReads=0
  $body=[string]$case.body
  $headers=@('Host: ' + [string]$case.host)
  if ($null -ne $case.origin) { $headers += ('Origin: ' + [string]$case.origin) }
  if ($null -ne $case.csrf) { $headers += ('X-Bez-CSRF: ' + [string]$case.csrf) }
  $headers += @('Content-Type: application/json',('Content-Length: ' + [Text.Encoding]::UTF8.GetByteCount($body)))
  $raw=([string]$case.method + ' ' + [string]$case.path + " HTTP/1.1\r\n") + ($headers -join "\r\n") + "\r\n\r\n" + $body
  $raw=$raw.Replace('\r',[string][char]13).Replace('\n',[string][char]10)
  $stream=[IO.MemoryStream]::new([Text.Encoding]::UTF8.GetBytes($raw))
  $client=[pscustomobject]@{ReceiveTimeout=0;Stream=$stream}
  $client | Add-Member -MemberType ScriptMethod -Name GetStream -Value { return $this.Stream }
  try { Handle-BezClient $client } finally { $stream.Dispose() }
  $results.Add(@{name=$case.name;replies=@($script:Replies.ToArray());executed=@($script:Executed.ToArray());stateReads=$script:StateReads})
}
Emit-Result @($results.ToArray())
`;

test("Windows HTTP validates Host, Origin and CSRF before state reads or action execution", { skip: !available }, () => {
  const action = JSON.stringify({ action: "profile", value: "full" });
  const base = { method: "POST", path: "/api/v1/actions", host: "127.0.0.1:28110", origin: "http://127.0.0.1:28110", csrf: "fresh-session", body: action };
  const cases = [
    { ...base, name: "browser-127" },
    { ...base, name: "browser-localhost", host: "localhost:28110", origin: "http://localhost:28110" },
    { ...base, name: "native-no-origin", origin: null },
    { ...base, name: "bad-host", host: "evil.test:28110", expected: "host_rejected" },
    { ...base, name: "bad-origin", origin: "https://evil.test", expected: "origin_rejected" },
    { ...base, name: "stale-csrf", csrf: "old-session", expected: "csrf_mismatch" },
    { ...base, name: "missing-csrf", csrf: null, expected: "csrf_mismatch" },
    { ...base, name: "case-sensitive-csrf", csrf: "FRESH-SESSION", expected: "csrf_mismatch" },
    { ...base, name: "session", method: "GET", path: "/api/v1/session", csrf: null, body: "" },
  ];
  const results = runPowerShell(httpHarness, cases);
  for (const row of results) {
    const fixture = cases.find(value => value.name === row.name)!;
    assert.equal(row.replies.length, 1, row.name);
    if ("expected" in fixture) {
      assert.equal(row.replies[0].status, 403, row.name);
      assert.equal(row.replies[0].body.code, fixture.expected, row.name);
      assert.equal(row.executed.length, 0, row.name);
      assert.equal(row.stateReads, 0, row.name + " must reject before observing or executing");
    } else if (row.name === "session") {
      assert.equal(row.replies[0].status, 200);
      assert.equal(row.replies[0].body.csrfToken, "fresh-session");
      assert.equal(row.executed.length, 0);
    } else {
      assert.equal(row.replies[0].status, 200, row.name + ": " + JSON.stringify(row.replies[0]));
      assert.deepEqual(row.executed, [{ action: "profile", value: "full" }], row.name);
    }
  }
});

test("Windows HTTP rejects malformed and non-object action bodies before dispatch", { skip: !available }, () => {
  const bodies = [
    "{", "null", "true", "42", '"off"', '[{"action":"off"}]',
    '{"action":"profile","value":["full"]}',
    '{"action":"profile","value":"FULL"}',
    '{"action":"off","value":null}',
    '{"action":"connection","value":"vpn"}',
    '{"action":"route-check","value":"example.com;Write-Host injected"}',
    '{"action":"off","unexpected":true}',
  ];
  const results = runPowerShell(httpHarness, bodies.map((body, i) => ({
    name: "invalid-" + i, method: "POST", path: "/api/v1/actions",
    host: "127.0.0.1:28110", origin: null, csrf: "fresh-session", body,
  })));
  for (const row of results) {
    assert.equal(row.replies.length, 1, row.name);
    assert.equal(row.replies[0].status, 400, bodies[Number(row.name.slice(8))] + ": " + JSON.stringify(row));
    assert.equal(row.executed.length, 0, row.name);
  }
});

test("Windows profile and config updates preserve local/global choice and keep an off connection stopped", { skip: !available }, () => {
  const result = runPowerShell(String.raw`
$AppDir=Join-Path $Scratch 'User Name';[void](New-Item -ItemType Directory -Path $AppDir)
$StatePath=Join-Path $AppDir 'state';$ConnectionPath=Join-Path $AppDir 'connection';$ConfigPath=Join-Path $AppDir 'config.json'
Set-Content -LiteralPath $ConfigPath -Value '{}'
Set-Content -LiteralPath $StatePath -Value 'mode=all'
$script:Calls=[Collections.Generic.List[string]]::new();$script:Running=$true;$script:Managed=$false
function Test-Windows {}
function Test-Installed { return $true }
function Test-BezOwnedXray { return $script:Running }
function Test-BezManagedProxy { return $script:Managed }
function Get-Config([string]$Mode) { $script:Calls.Add('config:' + $Mode) }
function Start-Xray { $script:Calls.Add('start');$script:Running=$true }
function Set-Autostart { $script:Calls.Add('autostart') }
function Remove-Autostart { $script:Calls.Add('remove-autostart') }
function Stop-Daemon { $script:Calls.Add('stop-daemon') }
function Stop-XrayProcess { $script:Calls.Add('stop-xray');$script:Running=$false }
function Wait-Proxy { return $true }
function Get-SystemProxySnapshot {return @{Flags=$(if($script:Managed){3}else{1});ProxyEnable=$(if($script:Managed){1}else{0});ProxyServer='127.0.0.1:28109';ProxyOverride='<local>';AutoConfigURL=''}}
function Enable-SystemProxy { $script:Calls.Add('enable');$script:Managed=$true;[IO.File]::WriteAllText($ProxyStatePath,(@{applied=(Get-SystemProxySnapshot)}|ConvertTo-Json -Depth 10)) }
function Restore-SystemProxy { $script:Calls.Add('restore');$script:Managed=$false }
function Die([string]$Message) { throw $Message }
Set-BezConnection 'local'
$local=@{calls=@($script:Calls.ToArray());desired=(Get-BezDesiredConnection);mode=(Get-Mode);managed=$script:Managed}
$script:Calls.Clear();Update-Bez
$updateLocal=@{calls=@($script:Calls.ToArray());desired=(Get-BezDesiredConnection);managed=$script:Managed}
Set-BezConnection 'off'
$script:Calls.Clear();Update-Bez
$updateOff=@{calls=@($script:Calls.ToArray());desired=(Get-BezDesiredConnection);running=$script:Running;managed=$script:Managed}
$script:Calls.Clear();Set-BezProfile 'smart'
$profileOff=@{calls=@($script:Calls.ToArray());desired=(Get-BezDesiredConnection);mode=(Get-Mode);running=$script:Running;managed=$script:Managed}
Set-BezConnection 'global'
$script:Calls.Clear();Update-Bez
$updateGlobal=@{calls=@($script:Calls.ToArray());desired=(Get-BezDesiredConnection);running=$script:Running;managed=$script:Managed}
$script:Calls.Clear();Set-BezProfile 'full'
$profileGlobal=@{calls=@($script:Calls.ToArray());desired=(Get-BezDesiredConnection);mode=(Get-Mode);running=$script:Running;managed=$script:Managed}
function Invoke-BezCli([string[]]$BezArgs) { $script:LastCli=@($BezArgs);return @{code=0;output='fixture'} }
[void](Invoke-BezDesktopAction ([pscustomobject]@{action='profile';value='full'}))
Emit-Result @{local=$local;updateLocal=$updateLocal;updateOff=$updateOff;profileOff=$profileOff;updateGlobal=$updateGlobal;profileGlobal=$profileGlobal;profileCommand=$script:LastCli}
`);
  assert.deepEqual(result.local, { calls: ["config:all", "autostart", "start", "restore"], desired: "local", mode: "all", managed: false });
  assert.deepEqual(result.updateLocal, { calls: ["config:all", "start", "restore"], desired: "local", managed: false });
  assert.deepEqual(result.updateOff, { calls: ["config:all"], desired: "local", running: false, managed: false });
  assert.deepEqual(result.profileOff, { calls: ["config:smart"], desired: "local", mode: "smart", running: false, managed: false });
  assert.deepEqual(result.updateGlobal, { calls: ["config:smart", "start", "enable"], desired: "global", running: true, managed: true });
  assert.deepEqual(result.profileGlobal, { calls: ["config:all", "start", "enable"], desired: "global", mode: "all", running: true, managed: true });
  assert.deepEqual(result.profileCommand, ["profile", "full"]);
});

test("Windows upgrade passes a staged path containing spaces to the verified candidate transaction", { skip: !available }, () => {
  const result = runPowerShell(String.raw`
$BinDir=Join-Path $Scratch 'User Name';[void](New-Item -ItemType Directory -Path $BinDir)
$CliPath=Join-Path $BinDir 'bez.ps1';$BaseUrl='https://vpn.example.com';$ConfigToken='runtime-fixture-token'
Set-Content -LiteralPath $CliPath -Value '# previous client'
$script:Launched=[Collections.Generic.List[object]]::new()
function Invoke-WebRequest($Uri,$Headers,$OutFile,$TimeoutSec,$MaximumRedirection,[switch]$UseBasicParsing) {
  [IO.File]::WriteAllText($OutFile,$script:Download)
}
function Invoke-BezUpgradeInstaller([string]$Path) {
  $script:Launched.Add(@{path=$Path;before=([IO.File]::ReadAllText($CliPath).Trim());exists=(Test-Path -LiteralPath $Path)})
  Copy-Item -LiteralPath $Path -Destination $CliPath -Force
}
$script:Download='function Install-Bez {'
$rejected=$false
try { Upgrade-Bez } catch { $rejected=$true }
$before=@{rejected=$rejected;client=(Get-Content -LiteralPath $CliPath -Raw).Trim();backedUp=(Test-Path ($CliPath+'.previous'));launched=$script:Launched.Count;pending=@(Get-ChildItem -LiteralPath $BinDir -Filter '.bez-upgrade-*').Count}
$script:Download=Get-Content -LiteralPath $Bootstrap -Raw
Upgrade-Bez
$after=@{clientMatches=((Get-Content -LiteralPath $CliPath -Raw) -eq $script:Download);backedUp=(Test-Path ($CliPath+'.previous'));launched=@($script:Launched.ToArray());pending=@(Get-ChildItem -LiteralPath $BinDir -Filter '.bez-upgrade-*').Count}
Emit-Result @{before=$before;after=$after}
`);
  assert.deepEqual(result.before, { rejected: true, client: "# previous client", backedUp: false, launched: 0, pending: 0 });
  assert.equal(result.after.clientMatches, true);
  assert.equal(result.after.backedUp, false);
  assert.equal(result.after.pending, 0);
  assert.equal(result.after.launched.length, 1);
  assert.equal(result.after.launched[0].before, "# previous client");
  assert.equal(result.after.launched[0].exists, true);
  assert.match(result.after.launched[0].path, /User Name/);
});

test("Windows tray refreshes session once and never replays an action from a stale poll", { skip: !available }, () => {
  const results = runPowerShell(String.raw`
Add-Type -AssemblyName System.Net.Http
if (-not ('System.Windows.Forms.ToolTipIcon' -as [type])) {
  Add-Type 'namespace System.Windows.Forms { public enum ToolTipIcon { None, Info, Warning, Error } }'
}
foreach ($name in @('Start-BezTrayAction','Invoke-BezTrayTick')) {
  $fn=$ast.Find({param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $name},$true)
  if (-not $fn) { throw ('missing native function ' + $name) }
  . ([scriptblock]::Create($fn.Extent.Text))
}
function Completed-Response([int]$Status,$Body) {
  $response=[Net.Http.HttpResponseMessage]::new([Net.HttpStatusCode]$Status)
  $response.Content=[Net.Http.StringContent]::new(($Body | ConvertTo-Json -Depth 20 -Compress))
  $completion=[Threading.Tasks.TaskCompletionSource[Net.Http.HttpResponseMessage]]::new()
  $completion.SetResult($response)
  return $completion.Task
}
function State-Body([string]$Token) {
  return @{schema=$BezDesktopContract.stateSchema;contractVersion=$BezDesktopContract.contractVersion;statusLabel='Fixture connected';csrfToken=$Token;menu=@()}
}
$results=[Collections.Generic.List[object]]::new()
foreach ($scenario in @('refresh','stale-poll','host-rejection','repeated-csrf')) {
  $script:Scenario=$scenario;$script:Posts=[Collections.Generic.List[object]]::new()
  $script:TrayBase='http://127.0.0.1:28110'
  $script:TrayState=@{csrfToken='old-session'}
  $script:TrayAction=$null;$script:TrayRetry=$null;$script:TrayPoll=$null;$script:TrayPollStale=$false;$script:TrayNextPoll=[DateTime]::MinValue
  $script:TrayIcon=[pscustomobject]@{Text='Fixture';ContextMenuStrip=[pscustomobject]@{Visible=$true};Warnings=0}
  $script:TrayIcon | Add-Member ScriptMethod ShowBalloonTip {param($time,$title,$message,$kind) $this.Warnings++}
  $script:TrayHttp=[pscustomobject]@{StateRequests=0}
  $script:TrayHttp | Add-Member ScriptMethod SendAsync {
    param($request)
    $script:Posts.Add(@{csrf=[string]($request.Headers.GetValues('X-Bez-CSRF') -join '');payload=($request.Content.ReadAsStringAsync().GetAwaiter().GetResult() | ConvertFrom-Json)})
    if ($script:Posts.Count -eq 1 -or $script:Scenario -eq 'repeated-csrf') {
      $code=if($script:Scenario -eq 'host-rejection'){'host_rejected'}else{'csrf_mismatch'}
      return (Completed-Response 403 @{code=$code;error='Fixture rejection'})
    }
    return (Completed-Response 200 @{ok=$true})
  }
  $script:TrayHttp | Add-Member ScriptMethod GetAsync {
    param($uri)
    $this.StateRequests++
    return (Completed-Response 200 (State-Body 'fresh-session'))
  }
  if ($scenario -eq 'stale-poll') { $script:TrayPoll=Completed-Response 200 (State-Body 'old-session') }
  Start-BezTrayAction @{action='off'}
  Invoke-BezTrayTick
  Invoke-BezTrayTick
  Invoke-BezTrayTick
  $results.Add(@{scenario=$scenario;posts=@($script:Posts.ToArray());warnings=$script:TrayIcon.Warnings;pendingRetry=[bool]$script:TrayRetry;stateRequests=$script:TrayHttp.StateRequests})
}
Emit-Result @($results.ToArray())
`);
  for (const row of results) {
    const expected = row.scenario === "host-rejection" ? ["old-session"] : ["old-session", "fresh-session"];
    assert.deepEqual(row.posts.map((post: any) => post.csrf), expected, row.scenario);
    assert.ok(row.posts.every((post: any) => JSON.stringify(post.payload) === '{"action":"off"}'), row.scenario);
    assert.equal(row.pendingRetry, false, row.scenario);
    assert.equal(row.warnings, ["host-rejection", "repeated-csrf"].includes(row.scenario) ? 1 : 0, row.scenario);
  }
});


test("Windows hosts handles a missing file and preserves failures from actual elevated jobs", { skip: !available }, () => {
  const result = runPowerShell(String.raw`
$env:SystemRoot=Join-Path $Scratch 'System Root'
$env:TEMP=$Scratch
$etc=Join-Path $env:SystemRoot 'System32/drivers/etc'
[void](New-Item -ItemType Directory -Path $etc -Force)
$script:HostsFile="$env:SystemRoot\System32\drivers\etc\hosts"
$AppDir=$Scratch;$ConfigPath=Join-Path $Scratch 'config.json'
Set-Content -LiteralPath $ConfigPath -Value '{"outbounds":[{"tag":"de-direct","settings":{"vnext":[{"address":"198.51.100.42"}]}}]}'
$script:DenyRead=$false;$script:DenyWrite=$false
$script:Flushes=0
$script:Reports=[Collections.Generic.List[string]]::new()
$script:JobErrors=[Collections.Generic.List[string]]::new()
$script:InitialPreferences=[Collections.Generic.List[string]]::new()
function Test-BezHostsTarget([string]$Ip) { return $true }
function Test-BezOwnedXray{return $false}
function Test-BezManagedProxy{return $false}
function Get-Mode{return 'smart'}
function Get-Content {
  [CmdletBinding()]param([string]$LiteralPath,[switch]$Raw)
  if($LiteralPath -eq $script:HostsFile -and $script:DenyRead){
    $PSCmdlet.WriteError([Management.Automation.ErrorRecord]::new(
      [UnauthorizedAccessException]::new('fixture hosts read denied'),
      'FixtureAccessDenied',[Management.Automation.ErrorCategory]::PermissionDenied,$LiteralPath))
    return
  }
  Microsoft.PowerShell.Management\Get-Content @PSBoundParameters
}
function Set-Content {
  [CmdletBinding()]param([string]$LiteralPath,$Value,[string]$Encoding)
  if($LiteralPath -eq $script:HostsFile -and $script:DenyWrite){
    $PSCmdlet.WriteError([Management.Automation.ErrorRecord]::new(
      [UnauthorizedAccessException]::new('fixture hosts write denied'),
      'FixtureAccessDenied',[Management.Automation.ErrorCategory]::PermissionDenied,$LiteralPath))
    return
  }
  Microsoft.PowerShell.Management\Set-Content @PSBoundParameters
  if((Split-Path -Leaf $LiteralPath) -like 'bez-hosts-*.txt'){$script:Reports.Add([string]$Value)}
}
function ipconfig {param($Flag);if($Flag -ne '/flushdns'){throw 'unexpected ipconfig call'};$script:Flushes++}
function Start-Process {
  param($FilePath,$Verb,[switch]$Wait,[switch]$PassThru,[string[]]$ArgumentList)
  if($FilePath -ne 'powershell.exe' -or $Verb -ne 'RunAs' -or -not $Wait -or -not $PassThru){throw 'expected elevated hosts job'}
  $jobPath=$ArgumentList[-1].Trim('"')
  $jobText=Microsoft.PowerShell.Management\Get-Content -LiteralPath $jobPath -Raw
  $code=0
  try {
    & {
      param($JobText)
      $ErrorActionPreference='Continue'
      $script:InitialPreferences.Add([string]$ErrorActionPreference)
      & ([scriptblock]::Create($JobText))
    } $jobText
  }catch{$code=1;$script:JobErrors.Add($_.Exception.Message)}
  return [pscustomobject]@{ExitCode=$code}
}
$preview=Get-BezHostsPreview
$state=Get-BezDesktopState
$missing=@{current=$preview.current;connection=$state.connection;off=(@($state.hosts.targets|Where-Object {$_.id -eq 'off'})[0].checked);exists=(Test-Path -LiteralPath $script:HostsFile)}
$target=[string]$BezHostsPolicy.targets[0].id
$targetIp=[string](Get-BezHostsAddress $target)
$detail=Set-BezHosts $target
$created=@{
  detail=$detail;exists=(Test-Path -LiteralPath $script:HostsFile)
  text=(Microsoft.PowerShell.Management\Get-Content -LiteralPath $script:HostsFile -Raw)
  current=(Get-BezHostsPreview).current;flushes=$script:Flushes;reports=@($script:Reports.ToArray())
}
Microsoft.PowerShell.Management\Add-Content -LiteralPath $script:HostsFile -Value @('127.0.0.1 localhost','192.0.2.15 unrelated.example')
$script:Flushes=0;$script:Reports.Clear()
$detail=Set-BezHosts 'off'
$off=@{
  detail=$detail;text=(Microsoft.PowerShell.Management\Get-Content -LiteralPath $script:HostsFile -Raw)
  current=(Get-BezHostsPreview).current;flushes=$script:Flushes;reports=@($script:Reports.ToArray())
}
$script:DenyRead=$true
$previewDenied=$false
try{[void](Get-BezHostsPreview)}catch{$previewDenied=$_.Exception.Message -match 'fixture hosts read denied'}
$failures=[Collections.Generic.List[object]]::new()
foreach($case in @('read','write')){
  $script:DenyRead=$case -eq 'read';$script:DenyWrite=$case -eq 'write'
  $script:Flushes=0;$script:Reports.Clear();$script:JobErrors.Clear()
  $before=Microsoft.PowerShell.Management\Get-Content -LiteralPath $script:HostsFile -Raw
  $rejected=$false
  try{[void](Set-BezHosts $target)}catch{$rejected=$true}
  $after=Microsoft.PowerShell.Management\Get-Content -LiteralPath $script:HostsFile -Raw
  $failures.Add(@{case=$case;rejected=$rejected;unchanged=($before -eq $after);flushes=$script:Flushes;reports=@($script:Reports.ToArray());errors=@($script:JobErrors.ToArray())})
}
Emit-Result @{missing=$missing;created=$created;off=$off;target=$target;targetIp=$targetIp;domains=@($BezHostsPolicy.domains);previewDenied=$previewDenied;failures=@($failures.ToArray());initialPreferences=@($script:InitialPreferences.ToArray());pending=@(Get-ChildItem -LiteralPath $Scratch -Filter 'bez-hosts-*').Count}
`);
  assert.deepEqual(result.missing, { current: "", connection: "off", off: true, exists: false });
  assert.equal(result.created.exists, true);
  assert.equal(result.created.detail, "hosts " + result.target + " applied");
  assert.match(result.created.text, /# >>> bez xray sni hosts >>>/);
  assert.ok(result.created.current.includes(result.targetIp));
  for (const domain of result.domains) {
    assert.ok(result.created.text.includes(result.targetIp + " " + domain), domain);
  }
  assert.equal(result.created.flushes, 1);
  assert.deepEqual(result.created.reports, ["hosts " + result.target + " applied"]);
  assert.equal(result.off.detail, "hosts off applied");
  assert.equal(result.off.current, "");
  assert.ok(result.off.text.includes("127.0.0.1 localhost"));
  assert.ok(result.off.text.includes("192.0.2.15 unrelated.example"));
  assert.ok(!result.off.text.includes("# >>> bez xray sni hosts >>>"));
  assert.equal(result.off.flushes, 1);
  assert.deepEqual(result.off.reports, ["hosts off applied"]);
  assert.equal(result.previewDenied, true, "an unreadable hosts file must remain an error");
  for (const failure of result.failures) {
    assert.equal(failure.rejected, true, failure.case);
    assert.equal(failure.unchanged, true, failure.case);
    assert.equal(failure.flushes, 0, failure.case + " must not flush DNS after a failed edit");
    assert.deepEqual(failure.reports, [], failure.case + " must not report an unapplied edit");
    assert.ok(failure.errors.some((error: string) => error.includes("fixture hosts " + failure.case + " denied")), failure.case);
  }
  assert.deepEqual(result.initialPreferences, ["Continue", "Continue", "Continue", "Continue"]);
  assert.equal(result.pending, 0, "temporary elevated jobs and result files are removed");
});

test("Windows profile rollback restores even a partial commit and retains a failed rollback backup", { skip: !available }, () => {
  const result = runPowerShell(String.raw`
$AppDir=Join-Path $Scratch 'profile'; [void](New-Item -ItemType Directory -Path $AppDir)
$ConfigPath=Join-Path $AppDir 'config.json'; $StatePath=Join-Path $AppDir 'state'
$script:Calls=[Collections.Generic.List[string]]::new(); $script:Running=$true
function Test-Installed { return $true }
function Test-BezOwnedXray { return $script:Running }
function Test-BezManagedProxy { return $true }
function Get-Config([string]$Mode,[switch]$ExplicitProfile,[switch]$ConfirmCached) {
  Set-Content -LiteralPath $ConfigPath -Value 'new'
  if ($script:Scenario -eq 'partial-commit') { throw 'write failed after replacing config' }
}
function Start-Xray { $script:Calls.Add('start') }
function Wait-Proxy { return ((Get-Content -LiteralPath $ConfigPath -Raw).Trim() -eq 'old') }
function Enable-SystemProxy { $script:Calls.Add('enable') }
function Restore-SystemProxy { $script:Calls.Add('restore') }
$rows=@()
foreach($scenario in @('partial-commit','start-failure','restore-failure')) {
  $script:Scenario=$scenario; $script:Calls.Clear()
  Set-Content -LiteralPath $ConfigPath -Value 'old'
  Set-Content -LiteralPath $StatePath -Value 'mode=smart'
  $beforeConfig=[IO.File]::ReadAllText($ConfigPath);$beforeState=[IO.File]::ReadAllText($StatePath)
  function Copy-Item {
    param($LiteralPath,$Destination,[switch]$Force,$ErrorAction)
    if($script:Scenario -eq 'restore-failure' -and $Destination -eq $ConfigPath -and $LiteralPath -ne $ConfigPath) { throw 'fixture restore disk failure' }
    Microsoft.PowerShell.Management\Copy-Item -LiteralPath $LiteralPath -Destination $Destination -Force -ErrorAction Stop
  }
  $errorText=''
  try { Set-BezProfile 'full' } catch { $errorText=$_.Exception.Message }
  $backups=@(Get-ChildItem -LiteralPath $AppDir -Force -Filter '.profile-rollback-*')
  $rows+=@{name=$scenario;failed=[bool]$errorText;unchanged=($beforeConfig -ceq [IO.File]::ReadAllText($ConfigPath));stateUnchanged=($beforeState -ceq [IO.File]::ReadAllText($StatePath));backups=$backups.Count;error=$errorText}
  foreach($backup in $backups) { Remove-Item -LiteralPath $backup.FullName -Recurse -Force }
}
Emit-Result $rows
`);
  for (const row of result) {
    assert.equal(row.failed, true, row.name);
    assert.equal(row.stateUnchanged, true, row.name);
    if (row.name === "restore-failure") {
      assert.equal(row.backups, 1, "keep previous config available if rollback cannot write it");
      assert.match(row.error, /rollback/i);
    } else {
      assert.equal(row.unchanged, true, row.name + " must restore previous configuration");
      assert.equal(row.backups, 0, row.name);
    }
  }
});

test("Windows HTTP warnings require matching explicit confirmation and preserve CSRF enforcement", { skip: !available }, () => {
  const original = String.raw`function Invoke-BezDesktopAction($Payload) {
  $script:Executed.Add($Payload)
  return @{ok=$true;detail='fixture action'}
}`;
  const harness = String.raw`
$script:ActualAction=(Get-Item function:Invoke-BezDesktopAction).ScriptBlock
function Invoke-BezCli([string[]]$BezArgs) {
  if ($BezArgs -ccontains '--use-cached') { $script:Applied++; return @{code=0;output='confirmed'} }
  return @{code=75;output='BEZ_CONFIRM_PROFILE_CACHE'}
}
function Test-BezHostsTarget([string]$Ip) { return $false }
` + httpHarness
    .replace(original, "function Invoke-BezDesktopAction($Payload) { $script:Executed.Add($Payload); return (& $script:ActualAction $Payload) }")
    .replace("$script:StateReads=0\n  $body", "$script:StateReads=0;$script:Applied=0\n  $body")
    .replace("stateReads=$script:StateReads})", "stateReads=$script:StateReads;applied=$script:Applied})");
  const base = { method: "POST", path: "/api/v1/actions", host: "127.0.0.1:28110", origin: null, csrf: "fresh-session" };
  const cases = [
    { ...base, name: "warning", body: JSON.stringify({ action: "profile", value: "full" }) },
    { ...base, name: "confirmed", body: JSON.stringify({ action: "profile", value: "full", confirmation: "profile-cache" }) },
    { ...base, name: "wrong-confirmation", body: JSON.stringify({ action: "profile", value: "full", confirmation: "hosts-unverified" }) },
    { ...base, name: "stale-csrf", csrf: "stale", body: JSON.stringify({ action: "profile", value: "full", confirmation: "profile-cache" }) },
    { ...base, name: "hosts-warning", body: JSON.stringify({ action: "hosts-target", value: "fin" }) },
  ];
  const results = runPowerShell(harness, cases);
  for (const row of results) {
    assert.equal(row.replies.length, 1, row.name);
    assert.equal(row.applied, row.name === "confirmed" ? 1 : 0, row.name);
    const expected = row.name === "confirmed" ? 200 : row.name === "wrong-confirmation" ? 400 : row.name === "stale-csrf" ? 403 : 409;
    assert.equal(row.replies[0].status, expected, JSON.stringify(row));
    if (expected === 409) { assert.equal(row.replies[0].body.code, "confirmation_required"); }
    if ([400, 403].includes(expected)) { assert.equal(row.executed.length, 0); }
  }
});

test("Windows hosts cannot confirm a rejected TLS certificate", { skip: !available }, () => {
  const result = runPowerShell(String.raw`
function curl.exe { $global:LASTEXITCODE=$script:ProbeExit; Write-Output '000' }
$rows=@()
foreach ($code in @(7,28,60)) {
  $script:ProbeExit=$code
  $errorText='';$valid=$false
  try { $valid=Test-BezHostsTarget '203.0.113.10' } catch { $errorText=$_.Exception.Message }
  $rows+=@{code=$code;valid=$valid;error=$errorText}
}
Emit-Result $rows
`);
  assert.equal(result[0].valid, false); assert.equal(result[0].error, "");
  assert.equal(result[1].valid, false); assert.equal(result[1].error, "");
  assert.match(result[2].error, /certificate verification failed/);
});
