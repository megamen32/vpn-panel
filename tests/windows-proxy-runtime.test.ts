import test from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { bezWindowsInstallerScript } from "../src/windows-installer.js";

const pwsh = process.env.BEZ_PWSH || (process.platform === "win32" ? "powershell.exe" : "/usr/bin/pwsh");
const available = process.platform === "win32" || existsSync(pwsh);
const generated = bezWindowsInstallerScript("https://vpn.example.invalid", "proxy-fixture-token");

function runPowerShell(body: string, input: unknown = {}): any {
  const directory = mkdtempSync(join(tmpdir(), "bez-windows-proxy-"));
  try {
    const client = join(directory, "bez.ps1");
    const harness = join(directory, "harness.ps1");
    const inputPath = join(directory, "input.json");
    writeFileSync(client, generated);
    writeFileSync(inputPath, JSON.stringify(input));
    writeFileSync(harness, String.raw`param([string]$Bootstrap,[string]$InputPath,[string]$Scratch)
$ErrorActionPreference='Stop'
$tokens=$null; $parseErrors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($Bootstrap,[ref]$tokens,[ref]$parseErrors)
if ($parseErrors.Count) { throw 'generated client must parse' }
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
$AppDir=$Scratch; $ConfigPath=Join-Path $Scratch 'config.json'
$ProxyStatePath=Join-Path $Scratch 'proxy-state.json'
$WebPort=28110
$XrayBin='C:\Users\fixture\AppData\Local\BezVPN\bin\xray.exe'
$BinDir='C:\Users\fixture\AppData\Local\BezVPN\bin'
$InternetSettings='fixture-registry'
function Write-FixtureJson([string]$Path,$Value) { [IO.File]::WriteAllText($Path,($Value | ConvertTo-Json -Depth 100),[Text.UTF8Encoding]::new($false)) }
function Emit-Result($Value) { Write-Output ('BEZ_PROXY_RESULT=' + ($Value | ConvertTo-Json -Depth 100 -Compress)) }
function Die([string]$Message) { throw $Message }
function Start-Sleep { param($Milliseconds,$Seconds) }
function Test-LocalPort([int]$Port) { return $true }
function Get-CimInstance { param($ClassName,$Filter,$ErrorAction) return @($script:Processes) }
function Get-NetTCPConnection { param($State,$LocalPort,$ErrorAction) return @($script:Listeners) }
function Get-BezHostsPreview { return @{current=''} }
function Get-Mode { return 'smart' }
function Get-ItemProperty { param($Path,$Name,$ErrorAction) return [pscustomobject]$script:Registry }
$script:Registry=@{ProxyEnable=1;ProxyServer='http=127.0.0.1:10809;https=127.0.0.1:10809;socks=127.0.0.1:10808';AutoConfigURL='';ProxyOverride='localhost;127.*;<local>'}
function Get-BezSmartDnsState { return @{state='not-installed';running=$false;installed=$false} }
function Stop-BezSmartDns {}
function Get-BezNativeProxySnapshot {
  $flags=if($script:Registry.ContainsKey('Flags')){[int]$script:Registry.Flags}else{
    1 -bor $(if($script:Registry.ProxyEnable){2}else{0}) -bor $(if($script:Registry.AutoConfigURL){4}else{0}) -bor $(if($script:Registry.DefaultConnectionSettings -is [byte[]]){[BitConverter]::ToInt32($script:Registry.DefaultConnectionSettings,8) -band 8}else{0})
  }
  return [ordered]@{Flags=$flags;ProxyEnable=[int]$script:Registry.ProxyEnable;ProxyServer=[string]$script:Registry.ProxyServer;AutoConfigURL=[string]$script:Registry.AutoConfigURL;ProxyOverride=[string]$script:Registry.ProxyOverride}
}
function Set-BezNativeProxySnapshot($Value) {
  $flags=if($null -ne $Value.Flags){[int]$Value.Flags}else{1 -bor $(if($Value.ProxyEnable){2}else{0}) -bor $(if($Value.AutoConfigURL){4}else{0})}
  foreach($name in @('ProxyEnable','ProxyServer','AutoConfigURL','ProxyOverride')) {Set-ItemProperty -Path $InternetSettings -Name $name -Value $Value.$name}
  Set-ItemProperty -Path $InternetSettings -Name Flags -Value $flags
}
$script:Processes=@()
$script:Listeners=@()
` + body);
    const result = spawnSync(pwsh, ["-NoLogo", "-NoProfile", "-NonInteractive", "-File", harness, client, inputPath, directory], {
      encoding: "utf8", timeout: 30_000, maxBuffer: 2 * 1024 * 1024,
    });
    assert.equal(result.status, 0, result.stderr || result.stdout);
    const line = result.stdout.split(/\r?\n/).find(row => row.startsWith("BEZ_PROXY_RESULT="));
    assert.ok(line, result.stdout);
    return JSON.parse(line.slice("BEZ_PROXY_RESULT=".length));
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
}

function config(socks = 10808, http = 10809) {
  return {
    inbounds: [
      { tag: "socks-in", port: socks, listen: "127.0.0.1", protocol: "socks", settings: { auth: "noauth", udp: true }, sniffing: { enabled: true, destOverride: ["http", "tls"], routeOnly: true } },
      { tag: "http-in", port: http, listen: "127.0.0.1", protocol: "http", sniffing: { enabled: true } },
    ],
    outbounds: [{ tag: "private-route", protocol: "vless", settings: { vnext: [{ address: "endpoint.invalid", port: 443, users: [{ id: "fixture-client", encryption: "none" }] }] } }],
    routing: { rules: [{ type: "field", inboundTag: ["socks-in", "http-in"], outboundTag: "private-route" }] },
  };
}

test("Windows proxy readiness rejects foreign listeners even when a Bez process exists", { skip: !available }, () => {
  const result = runPowerShell(String.raw`
Write-FixtureJson $ConfigPath $Fixture
$script:Processes=@([pscustomobject]@{ProcessId=71;ExecutablePath=$XrayBin})
$script:Listeners=@(
  [pscustomobject]@{LocalAddress='127.0.0.1';LocalPort=10808;OwningProcess=42},
  [pscustomobject]@{LocalAddress='127.0.0.1';LocalPort=10809;OwningProcess=42}
)
$foreign=Wait-Proxy
$script:Listeners[0].OwningProcess=71; $script:Listeners[1].OwningProcess=71
$own=Wait-Proxy
$script:Listeners[1].OwningProcess=72
$mixed=Wait-Proxy
Emit-Result @{foreign=$foreign;own=$own;mixed=$mixed}
`, config());
  assert.deepEqual(result, { foreign: false, own: true, mixed: false });
});

test("Windows downloads normalize only proxy inbounds before Xray validation", { skip: !available }, () => {
  const original = config();
  const result = runPowerShell(String.raw`
$BaseUrl='https://fixture.invalid';$ConfigToken='fixture'
$script:Downloaded=$Fixture
function Invoke-WebRequest { param([switch]$UseBasicParsing,$Uri,$Headers,$OutFile) Write-FixtureJson $OutFile $script:Downloaded }
function Test-XrayBinary {
  $script:Validated=Get-Content -LiteralPath $args[3] -Raw | ConvertFrom-Json
  $bytes=[IO.File]::ReadAllBytes($args[3])
  $script:HadBom=($bytes.Length -ge 3 -and $bytes[0] -eq 239 -and $bytes[1] -eq 187 -and $bytes[2] -eq 191)
  $global:LASTEXITCODE=0
}
$XrayBin='Test-XrayBinary'
Get-Config 'smart'
Emit-Result @{saved=(Get-Content -LiteralPath $ConfigPath -Raw | ConvertFrom-Json);validated=$script:Validated;bom=$script:HadBom;pac=(Get-PacText)}
`, original);
  const expected = structuredClone(original);
  expected.inbounds[0].port = 28108;
  expected.inbounds[1].port = 28109;
  assert.deepEqual(result.saved, expected);
  assert.deepEqual(result.validated, expected);
  assert.equal(result.bom, false);
  assert.match(result.pac, /PROXY 127\.0\.0\.1:28109/);
});

test("Windows reads legacy active proxy endpoints without rewriting the config", { skip: !available }, () => {
  const result = runPowerShell(String.raw`
Write-FixtureJson $ConfigPath $Fixture
$before=[IO.File]::ReadAllText($ConfigPath)
$script:Processes=@([pscustomobject]@{ProcessId=71;ExecutablePath=$XrayBin})
$script:Listeners=@(
  [pscustomobject]@{LocalAddress='127.0.0.1';LocalPort=10808;OwningProcess=71},
  [pscustomobject]@{LocalAddress='127.0.0.1';LocalPort=10809;OwningProcess=71}
)
$ports=Get-BezProxyPorts
$state=Get-BezDesktopState
Emit-Result @{ports=$ports;proxy=$state.proxy;running=$state.running;connection=$state.connection;pac=(Get-PacText);unchanged=($before -ceq [IO.File]::ReadAllText($ConfigPath))}
`, config());
  assert.equal(result.ports.SocksPort, 10808);
  assert.equal(result.ports.HttpPort, 10809);
  assert.equal(result.ports.Valid, true);
  assert.deepEqual(result.proxy, { http: "127.0.0.1:10809", socks: "127.0.0.1:10808" });
  assert.equal(result.running, true);
  assert.equal(result.connection, "global");
  assert.match(result.pac, /PROXY 127\.0\.0\.1:10809/);
  assert.equal(result.unchanged, true);
});

const registryHarness = String.raw`
$script:Writes=[Collections.Generic.List[string]]::new()
function Set-ItemProperty { param($Path,$Name,$Value) $script:Registry[$Name]=$Value; $script:Writes.Add([string]$Name) }
function Remove-ItemProperty { param($Path,$Name,$ErrorAction) $script:Registry.Remove([string]$Name); $script:Writes.Add([string]$Name) }
function Invoke-WinInetRefresh {}
function Set-OwnedListeners([int]$Socks,[int]$Http) {
  $script:Processes=@([pscustomobject]@{ProcessId=71;ExecutablePath=$XrayBin})
  $script:Listeners=@(
    [pscustomobject]@{LocalAddress='127.0.0.1';LocalPort=$Socks;OwningProcess=71},
    [pscustomobject]@{LocalAddress='127.0.0.1';LocalPort=$Http;OwningProcess=71}
  )
}
`;

test("Windows global proxy waits for owned sockets and preserves later foreign settings", { skip: !available }, () => {
  const result = runPowerShell(registryHarness + String.raw`
Write-FixtureJson $ConfigPath $Fixture
$script:Registry=@{ProxyEnable=1;ProxyServer='127.0.0.1:10809';AutoConfigURL='https://happ.invalid/original.pac';ProxyOverride='happ-local'}
$blocked=$false
try { Enable-SystemProxy } catch { $blocked=$true }
$untouched=($script:Writes.Count -eq 0 -and -not (Test-Path -LiteralPath $ProxyStatePath))
Set-OwnedListeners 28108 28109
Enable-SystemProxy
$checkpoint=Get-Content -LiteralPath $ProxyStatePath -Raw | ConvertFrom-Json
$script:Registry.AutoConfigURL='https://foreign.invalid/pac'
$beforeRestore=$script:Writes.Count
Restore-SystemProxy
$foreignSkipped=($beforeRestore -eq $script:Writes.Count -and -not (Test-Path -LiteralPath $ProxyStatePath))
$foreignPac=$script:Registry.AutoConfigURL
Enable-SystemProxy
$next=Get-Content -LiteralPath $ProxyStatePath -Raw | ConvertFrom-Json
$script:Registry.ProxyEnable=0
$beforeManualOff=$script:Writes.Count
Restore-SystemProxy
Emit-Result @{
  blocked=$blocked;untouched=$untouched
  firstBaseline=$checkpoint.ProxyServer;firstApplied=$checkpoint.applied.ProxyServer;baselinePac=$checkpoint.AutoConfigURL;appliedPac=$checkpoint.applied.AutoConfigURL
  foreignSkipped=$foreignSkipped;foreignPac=$foreignPac;freshBaselinePac=$next.AutoConfigURL
  manualOffPreserved=($script:Registry.ProxyEnable -eq 0 -and $script:Writes.Count -eq $beforeManualOff)
  checkpointClosed=(-not (Test-Path -LiteralPath $ProxyStatePath))
}
`, config(28108, 28109));
  assert.equal(result.blocked, true);
  assert.equal(result.untouched, true);
  assert.equal(result.firstBaseline, "127.0.0.1:10809");
  assert.equal(result.baselinePac, "https://happ.invalid/original.pac");
  assert.equal(result.appliedPac, "");
  assert.match(result.firstApplied, /127\.0\.0\.1:28109/);
  assert.equal(result.foreignSkipped, true);
  assert.equal(result.foreignPac, "https://foreign.invalid/pac");
  assert.equal(result.freshBaselinePac, "https://foreign.invalid/pac");
  assert.equal(result.manualOffPreserved, true);
  assert.equal(result.checkpointClosed, true);
});

test("Windows preserves the original proxy snapshot across owned legacy port migration", { skip: !available }, () => {
  const result = runPowerShell(registryHarness + String.raw`
Write-FixtureJson $ConfigPath $Fixture
$baseline=@{ProxyEnable=1;ProxyServer='127.0.0.1:10809';AutoConfigURL='';ProxyOverride='happ-original'}
Write-FixtureJson $ProxyStatePath $baseline
Set-OwnedListeners 10808 10809
Initialize-BezProxyCheckpoint
$legacy=Get-Content -LiteralPath $ProxyStatePath -Raw | ConvertFrom-Json
$normalized=Set-BezProxyConfigPorts $Fixture
Write-FixtureJson $ConfigPath $normalized
Set-OwnedListeners 28108 28109
Enable-SystemProxy
$current=Get-Content -LiteralPath $ProxyStatePath -Raw | ConvertFrom-Json
Restore-SystemProxy
Emit-Result @{legacyAdopted=($null -ne $legacy.applied);baseline=$current.ProxyServer;applied=$current.applied.ProxyServer;restored=(Get-SystemProxySnapshot);checkpointClosed=(-not (Test-Path -LiteralPath $ProxyStatePath))}
`, config());
  assert.equal(result.legacyAdopted, true);
  assert.equal(result.baseline, "127.0.0.1:10809");
  assert.match(result.applied, /127\.0\.0\.1:28109/);
  assert.deepEqual(result.restored, { Flags: 3, ProxyEnable: 1, ProxyServer: "127.0.0.1:10809", AutoConfigURL: "", ProxyOverride: "happ-original" });
  assert.equal(result.checkpointClosed, true);
});

test("Windows never attributes raw Happ proxy or neighboring Xray binaries to Bez", { skip: !available }, () => {
  const result = runPowerShell(registryHarness + String.raw`
Write-FixtureJson $ConfigPath $Fixture
$script:Registry=@{ProxyEnable=1;ProxyServer='127.0.0.1:10809';AutoConfigURL='';ProxyOverride='happ-current'}
Write-FixtureJson $ProxyStatePath @{ProxyEnable=0;ProxyServer='stale';AutoConfigURL='';ProxyOverride=''}
$script:Processes=@(
  [pscustomobject]@{ProcessId=42;ExecutablePath='C:\Program Files\FlyFrogLLC\Happ\core\xray.exe'},
  [pscustomobject]@{ProcessId=72;ExecutablePath=($BinDir + '-backup\xray.exe')}
)
$script:Listeners=@(
  [pscustomobject]@{LocalAddress='127.0.0.1';LocalPort=10808;OwningProcess=42},
  [pscustomobject]@{LocalAddress='127.0.0.1';LocalPort=10809;OwningProcess=42}
)
Initialize-BezProxyCheckpoint
Restore-SystemProxy
$script:Stopped=[Collections.Generic.List[int]]::new()
function Stop-Process { param([int]$Id,[switch]$Force,$ErrorAction) $script:Stopped.Add($Id) }
$script:Processes += [pscustomobject]@{ProcessId=71;ExecutablePath=$XrayBin}
Stop-XrayProcess
$check=Invoke-TelegramCheck
$route=Invoke-BezRouteCheck '['
Emit-Result @{writes=$script:Writes.Count;proxy=$script:Registry.ProxyServer;closed=(-not (Test-Path -LiteralPath $ProxyStatePath));stopped=@($script:Stopped.ToArray());check=$check;proxyRoute=$route.measurements.proxy}
`, config());
  assert.equal(result.writes, 0);
  assert.equal(result.proxy, "127.0.0.1:10809");
  assert.equal(result.closed, true);
  assert.deepEqual(result.stopped, [71]);
  assert.equal(result.check.error, "owned_proxy_unavailable");
  assert.equal(result.proxyRoute.detail, "owned_proxy_unavailable");
  assert.equal(result.proxyRoute.reachable, false);
});

test("Windows invalid or missing runtime config remains a readable inactive state", { skip: !available }, () => {
  const result = runPowerShell(String.raw`
$missing=Get-BezDesktopState
Write-FixtureJson $ConfigPath $Fixture
$invalid=Get-BezDesktopState
Emit-Result @{missingRunning=$missing.running;invalidRunning=$invalid.running;ports=(Get-BezProxyPorts);unchanged=((Get-Content -LiteralPath $ConfigPath -Raw | ConvertFrom-Json).inbounds[0].listen)}
`, { ...config(), inbounds: config().inbounds.map((inbound, i) => i === 0 ? { ...inbound, listen: "0.0.0.0" } : inbound) });
  assert.equal(result.missingRunning, false);
  assert.equal(result.invalidRunning, false);
  assert.equal(result.ports.Valid, false);
  assert.equal(result.ports.SocksPort, 28108);
  assert.equal(result.ports.HttpPort, 28109);
  assert.equal(result.unchanged, "0.0.0.0");
});

test("Windows rollback keeps Unicode proxy settings under an ANSI-default PowerShell reader", { skip: !available }, () => {
  const result = runPowerShell(registryHarness + String.raw`
Write-FixtureJson $ConfigPath $Fixture.config
$script:Registry=@{ProxyEnable=1;ProxyServer='127.0.0.1:10809';AutoConfigURL=[string]$Fixture.pac;ProxyOverride=[string]$Fixture.bypass}
function Get-Content {
  param([string]$LiteralPath,[switch]$Raw,[string]$Encoding)
  $bytes=[IO.File]::ReadAllBytes($LiteralPath)
  if ($Encoding -eq 'UTF8') { return [Text.Encoding]::UTF8.GetString($bytes) }
  return [Text.Encoding]::GetEncoding(28591).GetString($bytes)
}
Set-OwnedListeners 28108 28109
Enable-SystemProxy
$duringPac=$script:Registry.AutoConfigURL
Restore-SystemProxy
Emit-Result @{duringPac=$duringPac;restored=(Get-SystemProxySnapshot);closed=(-not (Test-Path -LiteralPath $ProxyStatePath))}
`, { config: config(28108, 28109), pac: "https://happ.invalid/настройки.pac", bypass: "локальный.домен;<local>" });
  assert.equal(result.duringPac ?? "", "");
  assert.equal(result.restored.ProxyServer, "127.0.0.1:10809");
  assert.equal(result.restored.AutoConfigURL, "https://happ.invalid/настройки.pac");
  assert.equal(result.restored.ProxyOverride, "локальный.домен;<local>");
  assert.equal(result.closed, true);
});

const reconnectHarness = String.raw`
$StatePath=Join-Path $Scratch 'state'
$BaseUrl='https://fixture.invalid';$ConfigToken='fixture'
$script:Downloads=[Collections.Generic.List[string]]::new()
$script:Events=[Collections.Generic.List[string]]::new()
$script:Validated=[Collections.Generic.List[object]]::new()
$script:OriginalDuringValidation=[Collections.Generic.List[string]]::new()
$script:RejectFirstValidation=$false;$script:RejectDownload=$false
function Test-Windows {}
function Test-Installed { return $true }
function Install-Cli {}
function Get-Xray {}
function Ensure-Tray {}
function Set-Autostart { $script:Events.Add('autostart') }
function Initialize-BezProxyCheckpoint { $script:Events.Add('checkpoint') }
function Apply-BezConnection { $script:Events.Add('apply') }
function Invoke-WebRequest {
  param([switch]$UseBasicParsing,$Uri,$Headers,$OutFile)
  $script:Downloads.Add([string]$Uri)
  if ($script:RejectDownload) { throw 'fixture network is unavailable' }
  Write-FixtureJson $OutFile $Fixture
}
function Test-XrayBinary {
  $script:Events.Add('test')
  $script:Validated.Add((Get-Content -LiteralPath $args[3] -Raw -Encoding UTF8 | ConvertFrom-Json))
  if (Test-Path -LiteralPath $ConfigPath) { $script:OriginalDuringValidation.Add([IO.File]::ReadAllText($ConfigPath)) }
  $global:LASTEXITCODE=0
  if ($script:RejectFirstValidation -and $script:Validated.Count -eq 1) { $global:LASTEXITCODE=1 }
}
$XrayBin='Test-XrayBinary'
function Start-Xray {
  $script:Events.Add('start')
  $script:Processes=@([pscustomobject]@{ProcessId=71;ExecutablePath=$XrayBin})
  $script:Listeners=@(
    [pscustomobject]@{LocalAddress='127.0.0.1';LocalPort=28108;OwningProcess=71},
    [pscustomobject]@{LocalAddress='127.0.0.1';LocalPort=28109;OwningProcess=71}
  )
}
function Reset-ReconnectFixture([string]$Mode='smart') {
  Get-ChildItem -LiteralPath $Scratch -Filter 'profile-cache-*' | Remove-Item -Force
  Write-FixtureJson $ConfigPath $Fixture
  if($Mode -in @('smart','all')) { Copy-Item -LiteralPath $ConfigPath -Destination (Get-BezProfileCachePath $Mode) }
  Set-Content -LiteralPath $StatePath -Value ('mode=' + $Mode) -Encoding ASCII
  $script:Downloads.Clear();$script:Events.Clear();$script:Validated.Clear();$script:OriginalDuringValidation.Clear()
  $script:Processes=@();$script:Listeners=@()
  $script:RejectFirstValidation=$false;$script:RejectDownload=$false
}
`;

test("Windows same-mode reconnect validates cached config without fetching or changing routing", { skip: !available }, () => {
  const original = config();
  const result = runPowerShell(reconnectHarness + String.raw`
$results=[Collections.Generic.List[object]]::new()
foreach ($mode in @('smart','all')) {
  Reset-ReconnectFixture $mode
  $before=[IO.File]::ReadAllText($ConfigPath)
  $script:RejectDownload=$true
  Activate-Bez $mode
  $results.Add(@{
    mode=$mode;downloads=$script:Downloads.Count;events=@($script:Events.ToArray())
    saved=(Get-Content -LiteralPath $ConfigPath -Raw -Encoding UTF8 | ConvertFrom-Json)
    validated=@($script:Validated.ToArray());oldUntouched=($script:OriginalDuringValidation[0] -ceq $before)
    state=([IO.File]::ReadAllText($StatePath).Trim());ready=(Test-BezProxyReady)
    temporaryFiles=@(Get-ChildItem -LiteralPath $Scratch -Filter '.config.*.json').Count
  })
}
Emit-Result @($results.ToArray())
`, original);
  const expected = structuredClone(original);
  expected.inbounds[0].port = 28108;
  expected.inbounds[1].port = 28109;
  for (const row of result) {
    assert.equal(row.downloads, 0);
    assert.deepEqual(row.events, ["test", "checkpoint", "autostart", "start", "apply"]);
    assert.deepEqual(row.saved, expected);
    assert.deepEqual(row.validated, [expected]);
    assert.equal(row.oldUntouched, true);
    assert.equal(row.state, "mode=" + row.mode);
    assert.equal(row.ready, true);
    assert.equal(row.temporaryFiles, 0);
  }
});

test("Windows profile changes and explicit update still download fresh config", { skip: !available }, () => {
  const result = runPowerShell(reconnectHarness + String.raw`
$results=[Collections.Generic.List[object]]::new()
Reset-ReconnectFixture
Activate-Bez 'all'
$results.Add(@{kind='profile';downloads=@($script:Downloads.ToArray());state=([IO.File]::ReadAllText($StatePath).Trim())})
Reset-ReconnectFixture
Update-Bez
$results.Add(@{kind='update';downloads=@($script:Downloads.ToArray());state=([IO.File]::ReadAllText($StatePath).Trim())})
Emit-Result @($results.ToArray())
`, config());
  assert.deepEqual(result, [
    { kind: "profile", downloads: ["https://fixture.invalid/api/user/client-xray-config?mode=all"], state: "mode=all" },
    { kind: "update", downloads: ["https://fixture.invalid/api/user/client-xray-config?mode=smart"], state: "mode=smart" },
  ]);
});

test("Windows reconnect falls back to fresh config for invalid cache or unknown saved mode", { skip: !available }, () => {
  const result = runPowerShell(reconnectHarness + String.raw`
$results=[Collections.Generic.List[object]]::new()
foreach ($kind in @('json','xray','state','missing-state','missing-cache')) {
  Reset-ReconnectFixture
  switch ($kind) {
    'json' { [IO.File]::WriteAllText($ConfigPath,'{invalid');[IO.File]::WriteAllText((Get-BezProfileCachePath 'smart'),'{invalid') }
    'xray' { $script:RejectFirstValidation=$true }
    'state' { Set-Content -LiteralPath $StatePath -Value 'mode=invalid' -Encoding ASCII }
    'missing-state' { Remove-Item -LiteralPath $StatePath }
    'missing-cache' { Remove-Item -LiteralPath (Get-BezProfileCachePath 'smart') }
  }
  Activate-Bez 'smart'
  $results.Add(@{
    kind=$kind;downloads=$script:Downloads.Count;validated=$script:Validated.Count
    ready=(Test-BezProxyReady);checkpoints=@($script:Events | Where-Object { $_ -eq 'checkpoint' }).Count
  })
}
Reset-ReconnectFixture
[IO.File]::WriteAllText($ConfigPath,'{invalid');[IO.File]::WriteAllText((Get-BezProfileCachePath 'smart'),'{invalid')
$before=[IO.File]::ReadAllText($ConfigPath)
$script:RejectDownload=$true
$failed=$false
try { Activate-Bez 'smart' } catch { $failed=$true }
Emit-Result @{
  cases=@($results.ToArray());failed=$failed;originalPreserved=($before -ceq [IO.File]::ReadAllText($ConfigPath))
  started=($script:Events -contains 'start');checkpoints=@($script:Events | Where-Object { $_ -eq 'checkpoint' }).Count
  temporaryFiles=@(Get-ChildItem -LiteralPath $Scratch -Filter '.config.*.json').Count
}
`, config());
  for (const row of result.cases) {
    assert.equal(row.downloads, 1, row.kind);
    assert.equal(row.validated, row.kind === "xray" ? 2 : 1, row.kind);
    assert.equal(row.ready, true, row.kind);
    assert.equal(row.checkpoints, 1, row.kind);
  }
  assert.equal(result.failed, true);
  assert.equal(result.originalPreserved, true);
  assert.equal(result.started, false);
  assert.equal(result.checkpoints, 0);
  assert.equal(result.temporaryFiles, 0);
});


test("service probes distinguish Xray and process-default 403", {skip:!available}, () => {
  const result=runPowerShell(String.raw`
function Get-BezProxyPorts { return @{HttpUrl='http://127.0.0.1:28109';Valid=$true} }
function Test-BezProxyReady($Ports) { return $true }
function Get-BezDesiredConnection { return 'global' }
$script:Requests=@()
function Invoke-WebRequest {
  param([switch]$UseBasicParsing,$Uri,$Method,$MaximumRedirection,$TimeoutSec,$ErrorAction,$Proxy)
  $explicit=$PSBoundParameters.ContainsKey('Proxy')
  $script:Requests+=@{url=$Uri;explicit=$explicit}
  $code=if ($Uri -like '*api.openai.com*') {401}
    elseif ($Uri -like '*chatgpt.com*' -and -not $explicit) {403}
    else {200}
  return @{StatusCode=$code}
}
$report=Invoke-TelegramCheck
Emit-Result @{report=$report;requests=$script:Requests}
`);
  assert.equal(result.report.ok,false);
  assert.equal(result.report.pathMismatch,true);
  assert.equal(result.report.codexSession,"not_tested");
  assert.equal(result.report.webSocket,"not_tested");
  assert.equal(result.requests.length,5);
  assert.equal(result.report.checks.find((c:any)=>c.id==="chatgpt"&&c.path==="xray").classification,"expected");
  assert.equal(result.report.checks.find((c:any)=>c.id==="chatgpt"&&c.path==="process-default").classification,"forbidden");
  assert.equal(result.report.checks.find((c:any)=>c.id==="openai"&&c.path==="xray").classification,"expected");
});


test("optional PAC diagnostics report unknown when native proxy information is unavailable", {skip:!available}, () => {
  const result=runPowerShell(String.raw`
$script:Registry.AutoConfigURL='http://127.0.0.1:28110/proxy.pac'
$own=Get-BezProxyDiagnostics
$script:Registry.AutoConfigURL='https://pac.example.invalid/private'
$external=Get-BezProxyDiagnostics
$script:Registry.AutoConfigURL=''
$script:Registry.DefaultConnectionSettings=[byte[]]::new(12)
$clear=Get-BezProxyDiagnostics
function Get-BezNativeProxySnapshot {throw 'fixture unavailable'}
$unknown=Get-BezProxyDiagnostics
Emit-Result @{own=$own;external=$external;clear=$clear;unknown=$unknown}
`);
  assert.equal(result.own.pac,"bez");
  assert.equal(result.own.conflict,true);
  assert.equal(result.external.pac,"external");
  assert.equal(result.external.conflict,true);
  assert.equal(result.clear.conflict,false);
  assert.equal(result.unknown.pac,"unknown");
  assert.equal(result.unknown.conflict,null);
});

test("Windows cached profile fallback binds account and origin and never bypasses TLS or HTTP errors", { skip: !available }, () => {
  const rows=runPowerShell(String.raw`
$StatePath=Join-Path $Scratch 'state'
$BaseUrl='https://fixture.invalid';$ConfigToken='fixture'
$script:Origin=$BaseUrl
function Invoke-WebRequest {
  param([switch]$UseBasicParsing,$Uri,$Headers,$OutFile,$ErrorAction,$TimeoutSec)
  if ($script:Failure -eq 'http') { throw [Net.WebException]::new('HTTP authorization failure',[Net.WebExceptionStatus]::ProtocolError) }
  if ($script:Failure -eq 'tls') { throw [Net.WebException]::new('certificate failure',[Net.WebExceptionStatus]::TrustFailure) }
  throw [Net.WebException]::new('network unavailable',[Net.WebExceptionStatus]::Timeout)
}
function Test-XrayBinary { $global:LASTEXITCODE=0 }
$XrayBin='Test-XrayBinary'
$rows=@()
foreach($kind in @('unconfirmed','confirmed','http','tls','wrong-account','wrong-origin','invalid-cache')) {
  Get-ChildItem -LiteralPath $Scratch -Filter 'profile-cache-*' | Remove-Item -Force
  $BaseUrl=$script:Origin;$ConfigToken='fixture';$script:Failure=$kind
  Write-FixtureJson $ConfigPath $Fixture
  Set-Content -LiteralPath $StatePath -Value 'mode=smart'
  $cached=Get-BezProfileCachePath 'all'
  $full=$Fixture | ConvertTo-Json -Depth 100 | ConvertFrom-Json
  $full.outbounds[0].tag='full-route'
  Write-FixtureJson $cached $full
  $before=[IO.File]::ReadAllText($ConfigPath)
  if ($kind -eq 'wrong-account') { $ConfigToken='different-account' }
  if ($kind -eq 'wrong-origin') { $BaseUrl='https://other.invalid' }
  if ($kind -eq 'invalid-cache') { [IO.File]::WriteAllText($cached,'{invalid') }
  $errorText=''
  try { Get-Config 'all' -ExplicitProfile -ConfirmCached:($kind -ne 'unconfirmed') } catch { $errorText=$_.Exception.Message }
  $rows+=@{kind=$kind;error=$errorText;unchanged=($before -ceq [IO.File]::ReadAllText($ConfigPath));pending=@(Get-ChildItem -LiteralPath $Scratch -Filter '.config.*.json').Count}
}
Emit-Result $rows
`,config());
  for(const row of rows) {
    assert.equal(row.pending,0,row.kind);
    if(row.kind==="confirmed") { assert.equal(row.error,"");assert.equal(row.unchanged,false); }
    else {
      assert.equal(row.unchanged,true,row.kind);
      assert.ok(row.error,row.kind);
      assert.equal(row.error==="BEZ_CONFIRM_PROFILE_CACHE",row.kind==="unconfirmed",row.kind);
    }
  }
});

test("Smart DNS owns Direct while preserving the original PAC and WPAD across Global transitions", {skip:!available},()=>{
  const r=runPowerShell(registryHarness+String.raw`
Write-FixtureJson $ConfigPath $Fixture
$script:Registry=@{Flags=15;ProxyEnable=1;ProxyServer='proxy.example:8080';AutoConfigURL='https://pac.example/personal.pac';ProxyOverride='internal;<local>'}
Set-OwnedListeners 28108 28109
Enable-BezDirectSystemProxy
$direct=Get-SystemProxySnapshot
Enable-SystemProxy
$global=Get-SystemProxySnapshot
Restore-SystemProxy
Emit-Result @{direct=$direct;global=$global;restored=(Get-SystemProxySnapshot);closed=(-not(Test-Path $ProxyStatePath))}
`,config(28108,28109));
  assert.equal(r.direct.Flags,1);
  assert.equal(r.direct.ProxyEnable,0);
  assert.equal(r.direct.AutoConfigURL,"");
  assert.equal(r.global.Flags,3);
  assert.deepEqual(r.restored,{Flags:15,ProxyEnable:1,ProxyServer:"proxy.example:8080",AutoConfigURL:"https://pac.example/personal.pac",ProxyOverride:"internal;<local>"});
  assert.equal(r.closed,true);
});

test("later WPAD changes are not overwritten when leaving Smart DNS", {skip:!available},()=>{
  const r=runPowerShell(registryHarness+String.raw`
Write-FixtureJson $ConfigPath $Fixture
Set-OwnedListeners 28108 28109
Enable-BezDirectSystemProxy
$script:Registry.Flags=9
$before=$script:Writes.Count
Restore-SystemProxy
Emit-Result @{flags=$script:Registry.Flags;writes=($script:Writes.Count-$before);closed=(-not(Test-Path $ProxyStatePath))}
`,config(28108,28109));
  assert.equal(r.flags,9);
  assert.equal(r.writes,0);
  assert.equal(r.closed,true);
});

test("a failed native proxy transition restores its partial write", {skip:!available},()=>{
  const r=runPowerShell(registryHarness+String.raw`
Write-FixtureJson $ConfigPath $Fixture
Set-OwnedListeners 28108 28109
$script:Registry=@{Flags=13;ProxyEnable=0;ProxyServer='old:8080';AutoConfigURL='https://pac.example/a';ProxyOverride='local'}
$before=Get-SystemProxySnapshot
$script:NativeCalls=0
function Set-BezNativeProxySnapshot($Value) {
  $script:NativeCalls++
  if($script:NativeCalls -eq 1) {$script:Registry.ProxyServer=$Value.ProxyServer;throw 'native setter interrupted'}
  foreach($name in @('Flags','ProxyEnable','ProxyServer','AutoConfigURL','ProxyOverride')) {$script:Registry[$name]=$Value.$name}
}
$caught=''
try{Enable-SystemProxy}catch{$caught=$_.Exception.Message}
Emit-Result @{error=$caught;before=$before;after=(Get-SystemProxySnapshot);closed=(-not(Test-Path $ProxyStatePath))}
`,config(28108,28109));
  assert.match(r.error,/native setter interrupted/);
  assert.deepEqual(r.after,r.before);
  assert.equal(r.closed,true);
});

test("WinINET native interop compiles before any network mutation", {skip:!available},()=>{
  const r=runPowerShell(String.raw`
Initialize-BezWinInetNative
Emit-Result @{compiled=($null -ne ('BezWinInetOptions' -as [type]))}
`);
  assert.equal(r.compiled,true);
});
