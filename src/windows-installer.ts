// REMOVE_AFTER(2027-03-30): the Windows client of 1.4 in PowerShell, with the
// windows-*.ts files it is made of. The client in Rust replaces it. First drop the
// import check of it in scripts/bez-release-lib.mjs.
import { BEZ_DASHBOARD_HTML } from "./bez-web-ui.js";
import { BEZ_PAC_TEMPLATE } from "./bez-pac.js";
import { BEZ_CLIENT_VERSION } from "./bez-version.js";
import { bezDesktopPowerShellSupport } from "./bez-desktop-contract.js";
import { windowsSupportPowerShell } from "./windows-support.js";
import { windowsDesktopPowerShell } from "./windows-desktop.js";
import { windowsWslIntegrationPowerShell } from "./windows-wsl-integration.js";
import { windowsSmartDnsPowerShell } from "./windows-smart-dns.js";
import { windowsProxyNativePowerShell } from "./windows-proxy-native.js";
import { windowsWslDiagnosticsPowerShell } from "./windows-wsl-status.js";
import { BEZ_HOSTS_PROBE_URL, BEZ_HOSTS_DOMAINS, getBezHostsTargets, BEZ_HOSTS_LEGACY_WINDOWS_BEGIN, BEZ_HOSTS_LEGACY_WINDOWS_END } from "./bez-hosts.js";

/**
 * Dashboard HTML served by the Windows bez client at http://127.0.0.1:28110/.
 * Embedded into the PowerShell script as UTF-8 base64 so the .ps1 itself stays
 * plain ASCII (Windows PowerShell 5.1 parses BOM-less UTF-8 as ANSI).
 * __BEZ_CSRF__ is replaced at runtime by the web server.
 */
const DASHBOARD_HTML = BEZ_DASHBOARD_HTML;

/**
 * Rootless Windows bez client. Mirrors the macOS installer command surface
 * (install|smart|all|update|off|status|logs|proxy|unproxy plus a local web
 * dashboard on 127.0.0.1:28110 like `bez web` on macOS) with user-only
 * mechanisms: per-user Xray under LOCALAPPDATA, autostart via HKCU Run keys,
 * and the per-user WinINET proxy instead of networksetup. The Xray config is
 * platform independent, so the client reuses the fixed
 * /api/user/client-xray-config endpoint.
 *
 * The generated script must stay plain ASCII: Windows PowerShell 5.1 parses
 * BOM-less UTF-8 as ANSI, and the bootstrap path pipes it through iex. The
 * dashboard HTML travels inside the script as UTF-8 base64 for that reason.
 */
/**
 * Install the rootless Windows client with the token of the account.
 *
 * The token travels in a header, not in the query: a URL ends up in the
 * access log of every proxy on the way, and a credential must not.
 */
export function bezWindowsInstallerCommand(publicBaseUrl: string, token: string): string {
  const base = publicBaseUrl.replace(/\/+$/, "");
  const safeToken = token.replace(/\x27/g, "\x27\x27").replace(/[\r\n]/g, "");
  return `iwr -useb -Headers @{Authorization='Bearer ${safeToken}'} '${base}/install/bez-windows' | iex`;
}

export function bezWindowsInstallerScript(publicBaseUrl: string, clientToken: string): string {
  const script = String.raw`# Bez rootless Windows client (generated; run: bez install)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch {}

function Die([string]$Message) {
  Write-Host ('bez: ' + $Message)
  exit 1
}
function Test-Windows {
  if ($env:OS -ne 'Windows_NT' -or -not $env:LOCALAPPDATA) { Die 'Windows user session only' }
}
Test-Windows

$BaseUrl = '__BEZ_BASE_URL__'
$ConfigToken = '__BEZ_CONFIG_TOKEN__'
$BezClientVersion = '__BEZ_VERSION__'
$BezHostsPolicy = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('__BEZ_HOSTS_B64__')) | ConvertFrom-Json
$XrayVersion = '26.6.1'
$WebPort = 28110
$BezWindowsProxyPorts = @{ Socks = 28108; Http = 28109 }

$AppDir = Join-Path $env:LOCALAPPDATA 'BezVPN'
$BinDir = Join-Path $AppDir 'bin'
$CliPath = Join-Path $BinDir 'bez.ps1'
$XrayBin = Join-Path $BinDir 'xray.exe'
$ConfigPath = Join-Path $AppDir 'config.json'
$StatePath = Join-Path $AppDir 'state'
$ConnectionPath = Join-Path $AppDir 'connection'
$ProxyStatePath = Join-Path $AppDir 'proxy-state.json'
$DaemonPath = Join-Path $AppDir 'bez-daemon.ps1'
$LogPath = Join-Path $AppDir 'bez.log'
$ErrLogPath = Join-Path $AppDir 'bez-err.log'
$WebLogPath = Join-Path $AppDir 'bez-web.log'
$DashboardHtmlB64 = '__BEZ_HTML_B64__'
$RunKeyName = 'BezVPN'
$WebRunKeyName = 'BezVPN-Web'
$TrayRunKeyName = 'BezVPN-Tray'
$InternetSettings = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
$RunKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'

function Test-Installed {
  ((Test-Path $XrayBin) -and (Test-Path $ConfigPath))
}
function Get-Mode {
  $mode = 'smart'
  if (Test-Path $StatePath) {
    $first = Get-Content -Path $StatePath -ErrorAction SilentlyContinue | Select-Object -First 1
    $mode = ([string]$first) -replace '^mode=', ''
  }
  if ($mode -ne 'smart' -and $mode -ne 'all') { $mode = 'smart' }
  return $mode
}
function Add-UserPath([string]$Dir) {
  if (-not (($env:Path -split ';') -contains $Dir)) { $env:Path = $Dir + ';' + $env:Path }
  $current = (Get-ItemProperty -Path 'HKCU:\Environment' -Name Path -ErrorAction SilentlyContinue).Path
  if ($current -and $current.ToLower().Contains($Dir.ToLower())) { return }
  $newPath = if ($current) { ($current.TrimEnd(';') + ';' + $Dir) } else { $Dir }
  New-ItemProperty -Path 'HKCU:\Environment' -Name Path -Value $newPath -PropertyType String -Force | Out-Null
  if (-not ($script:NativeType)) {
    $script:NativeType = Add-Type -Namespace Bez -Name Native -MemberDefinition '[DllImport("user32.dll", SetLastError=true, CharSet=CharSet.Auto)] public static extern IntPtr SendMessageTimeout(IntPtr hWnd, uint Msg, UIntPtr wParam, string lParam, uint fuFlags, uint uTimeout, out UIntPtr lpdwResult);' -PassThru
  }
  $result = [UIntPtr]::Zero
  [void]$script:NativeType::SendMessageTimeout([IntPtr]0xffff, 0x1A, [UIntPtr]::Zero, 'Environment', 2, 5000, [ref]$result)
}
function Write-BezInstallFile([string]$Source,[string]$Destination) {
  $staged=Join-Path ([IO.Path]::GetDirectoryName($Destination)) ('.install-write-'+[Guid]::NewGuid().ToString('N'))
  try {
    Copy-Item -LiteralPath $Source -Destination $staged -ErrorAction Stop
    if (Test-Path -LiteralPath $Destination) { [IO.File]::Replace($staged,$Destination,[NullString]::Value) }
    else { [IO.File]::Move($staged,$Destination) }
  } finally { if (Test-Path -LiteralPath $staged) { Remove-Item -LiteralPath $staged -Force -ErrorAction SilentlyContinue } }
}
function New-BezInstallCheckpoint([string[]]$Paths,[string]$Prefix='install') {
  $directory=Join-Path $AppDir ('.'+$Prefix+'-rollback-'+[Guid]::NewGuid().ToString('N'))
  [void](New-Item -ItemType Directory -Path $directory -ErrorAction Stop)
  $files=@()
  try {
    foreach ($path in $Paths) {
      $saved=Join-Path $directory ([string]$files.Count)
      $existed=Test-Path -LiteralPath $path
      if ($existed) { Copy-Item -LiteralPath $path -Destination $saved -ErrorAction Stop }
      $files+=@{path=$path;saved=$saved;existed=$existed}
    }
    $checkpoint=@{directory=$directory;files=$files}
    [IO.File]::WriteAllText((Join-Path $directory 'files.json'),($checkpoint|ConvertTo-Json -Depth 5),[Text.UTF8Encoding]::new($false))
    return $checkpoint
  } catch { Remove-Item -LiteralPath $directory -Recurse -Force -ErrorAction SilentlyContinue; throw }
}
function Restore-BezInstallCheckpoint($Checkpoint) {
  $failures=@()
  foreach ($file in $Checkpoint.files) {
    try {
      if ($file.existed) { Write-BezInstallFile $file.saved $file.path }
      elseif (Test-Path -LiteralPath $file.path) { Remove-Item -LiteralPath $file.path -Force -ErrorAction Stop }
    } catch { $failures+=([IO.Path]::GetFileName($file.path)+': '+$_.Exception.Message) }
  }
  if ($failures.Count -gt 0) { throw ('file rollback failed: '+($failures -join '; ')+'; backups: '+$Checkpoint.directory) }
}
function Remove-BezInstallCheckpoint($Checkpoint) {
  if ($null -ne $Checkpoint) { Remove-Item -LiteralPath $Checkpoint.directory -Recurse -Force -ErrorAction SilentlyContinue }
}
function Assert-BezCliCandidate([string]$Path) {
  $parseTokens=$null; $parseErrors=$null
  $ast=[Management.Automation.Language.Parser]::ParseFile($Path,[ref]$parseTokens,[ref]$parseErrors)
  if ($parseErrors.Count -gt 0) { throw 'downloaded installer is not valid PowerShell' }
  $content=[IO.File]::ReadAllText($Path)
  $functions=@($ast.EndBlock.Statements | Where-Object { $_ -is [Management.Automation.Language.FunctionDefinitionAst] } | ForEach-Object { $_.Name })
  if (-not $content.StartsWith('# Bez rootless Windows client') -or $functions -cnotcontains 'Install-Bez' -or $functions -cnotcontains 'Start-WebServe') { throw 'invalid installer response' }
  foreach ($entry in @(@{name='BaseUrl';value=$BaseUrl},@{name='ConfigToken';value=$ConfigToken},@{name='BezClientVersion';value=$BezClientVersion})) {
    $literal='$'+$entry.name+" = '"+$entry.value.Replace("'","''")+"'"
    if ($content -cnotmatch ('(?m)^'+[regex]::Escape($literal)+'\r?$')) { throw ('installer '+$entry.name+' does not match this request') }
  }
}
function Install-Cli([switch]$KeepBackup) {
  [void](New-Item -ItemType Directory -Path $BinDir -Force)
  $launcher=Join-Path $BinDir 'bez.cmd'
  $checkpoint=New-BezInstallCheckpoint @($CliPath,$launcher) 'cli'
  $download=Join-Path $BinDir ('.bez.'+[Guid]::NewGuid().ToString('N')+'.ps1')
  $stagedLauncher=Join-Path $BinDir ('.bez.'+[Guid]::NewGuid().ToString('N')+'.cmd')
  $keep=$false; $complete=$false
  try {
    if ($PSCommandPath -and (Test-Path -LiteralPath $PSCommandPath)) { Copy-Item -LiteralPath $PSCommandPath -Destination $download -ErrorAction Stop }
    else { Invoke-WebRequest -UseBasicParsing -Uri ($BaseUrl+'/install/bez-windows') -Headers @{Authorization=('Bearer '+$ConfigToken)} -OutFile $download -TimeoutSec 25 -MaximumRedirection 0 }
    Assert-BezCliCandidate $download
    $bezCmd='@echo off'+[char]13+[char]10+'powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0bez.ps1" %*'
    [IO.File]::WriteAllText($stagedLauncher,$bezCmd,[Text.Encoding]::ASCII)
    Write-BezInstallFile $download $CliPath
    Write-BezInstallFile $stagedLauncher $launcher
    Add-UserPath $BinDir
    $complete=$true
  } catch {
    $applyFailure=$_
    try { Restore-BezInstallCheckpoint $checkpoint }
    catch { $keep=$true; throw ('CLI installation failed; rollback failed; backups retained in '+$checkpoint.directory+': '+$_.Exception.Message) }
    throw $applyFailure
  } finally {
    foreach ($temporary in @($download,$stagedLauncher)) { if (Test-Path -LiteralPath $temporary) { Remove-Item -LiteralPath $temporary -Force -ErrorAction SilentlyContinue } }
    if (-not $keep -and (-not $KeepBackup -or -not $complete)) { Remove-BezInstallCheckpoint $checkpoint }
  }
  if ($KeepBackup) { return $checkpoint }
}
function Test-BezInstallXray {
  if (-not (Test-Path -LiteralPath $XrayBin)) { return $false }
  if (Test-BezOwnedXray) { return $true }
  $process=New-Object Diagnostics.Process
  try {
    $process.StartInfo=New-Object Diagnostics.ProcessStartInfo
    $process.StartInfo.FileName=$XrayBin; $process.StartInfo.Arguments='version'
    $process.StartInfo.UseShellExecute=$false; $process.StartInfo.CreateNoWindow=$true
    $process.StartInfo.RedirectStandardOutput=$true; $process.StartInfo.RedirectStandardError=$true
    if (-not $process.Start()) { return $false }
    $stdout=$process.StandardOutput.ReadToEndAsync(); $stderr=$process.StandardError.ReadToEndAsync()
    if (-not $process.WaitForExit(5000)) { $process.Kill(); return $false }
    return ($process.ExitCode -eq 0)
  } catch { return $false } finally { $process.Dispose() }
}
function Get-BezInstallUiProcesses {
  $path='(?:"'+[regex]::Escape($CliPath)+'"|'+[regex]::Escape($CliPath)+')'
  $pattern='(?:^|\s)-File\s+'+$path+'\s+(?:web-serve|tray-serve)(?:\s|$)'
  return @(Get-CimInstance -ClassName Win32_Process -Filter "Name = 'powershell.exe'" -ErrorAction Stop | Where-Object {
    $_.ProcessId -ne $PID -and $_.CommandLine -and $_.CommandLine -imatch $pattern
  })
}
function Stop-BezInstallUi {
  foreach ($process in @(Get-BezInstallUiProcesses)) {
    try {
      Stop-Process -Id $process.ProcessId -Force -ErrorAction Stop
      Wait-Process -Id $process.ProcessId -Timeout 5 -ErrorAction SilentlyContinue
      if (Get-Process -Id $process.ProcessId -ErrorAction SilentlyContinue) { throw 'owned dashboard process did not stop' }
    } catch { if (Get-Process -Id $process.ProcessId -ErrorAction SilentlyContinue) { throw } }
  }
}
function Test-BezInstallUiReady([string]$ExpectedVersion) {
  $response=$null; $reader=$null
  try {
    $owned=@(Get-BezInstallUiProcesses | ForEach-Object { [int]$_.ProcessId })
    $listeners=@(Get-NetTCPConnection -LocalPort $WebPort -State Listen -ErrorAction SilentlyContinue | Where-Object { $_.LocalAddress -eq '127.0.0.1' -and $owned -contains [int]$_.OwningProcess })
    if ($listeners.Count -eq 0) { return $false }
    $request=[Net.HttpWebRequest]::Create('http://127.0.0.1:'+$WebPort+'/api/v1/state')
    $request.Proxy=$null; $request.AllowAutoRedirect=$false; $request.Timeout=1500; $request.ReadWriteTimeout=1500
    $response=$request.GetResponse(); $reader=New-Object IO.StreamReader($response.GetResponseStream())
    $state=$reader.ReadToEnd()|ConvertFrom-Json
    return ($state.clientVersion -ceq $ExpectedVersion)
  } catch { return $false }
  finally { if ($null -ne $reader) { $reader.Dispose() }; if ($null -ne $response) { $response.Close() } }
}
function Restart-BezInstallUi {
  Stop-BezInstallUi
  $content=[IO.File]::ReadAllText($CliPath)
  $version=([regex]::Match($content,"(?m)^[$]BezClientVersion = '([^']+)'")).Groups[1].Value
  if (-not $version) { throw 'installed CLI has no version' }
  Ensure-Tray
  $deadline=[DateTime]::UtcNow.AddSeconds(15)
  do {
    if (Test-BezInstallUiReady $version) { return }
    Start-Sleep -Milliseconds 250
  } while ([DateTime]::UtcNow -lt $deadline)
  throw 'updated dashboard did not become ready'
}
function Get-XrayAsset {
  switch ($env:PROCESSOR_ARCHITECTURE) {
    'AMD64' { return 'Xray-windows-64.zip' }
    'ARM64' { return 'Xray-windows-arm64-v8a.zip' }
    default { throw 'unsupported Windows architecture' }
  }
}
function Invoke-Download([string]$Uri, [string]$OutFile) {
  Invoke-WebRequest -UseBasicParsing -Uri $Uri -OutFile $OutFile -TimeoutSec 120
}
function Get-Xray {
  $asset = Get-XrayAsset
  $work = Join-Path $AppDir ('.xray-' + [Guid]::NewGuid().ToString('N'))
  New-Item -ItemType Directory -Path $work -Force | Out-Null
  try {
    $zip = Join-Path $work 'xray.zip'
    $dgst = Join-Path $work 'xray.dgst'
    $unpacked = Join-Path $work 'unpacked'
    $release = 'https://github.com/XTLS/Xray-core/releases/download/v' + $XrayVersion
    Invoke-Download ($release + '/' + $asset) $zip
    Invoke-Download ($release + '/' + $asset + '.dgst') $dgst
    $match = Select-String -Path $dgst -Pattern '[0-9a-f]{64}' | Select-Object -First 1
    $expected = if ($match) { $match.Matches[0].Value } else { '' }
    $actual = (Get-FileHash -Path $zip -Algorithm SHA256).Hash.ToLower()
    if (-not $expected -or $expected -ne $actual) { throw 'Xray SHA-256 verification failed' }
    Expand-Archive -Path $zip -DestinationPath $unpacked -Force
    $exe = Join-Path $unpacked 'xray.exe'
    if (-not (Test-Path $exe)) { throw 'Xray archive has no executable' }
    New-Item -ItemType Directory -Path $BinDir -Force | Out-Null
    Move-Item -Path $exe -Destination $XrayBin -Force
  } finally {
    Remove-Item -Path $work -Recurse -Force -ErrorAction SilentlyContinue
  }
}
function New-BezProxyPorts([int]$SocksPort, [int]$HttpPort, [bool]$Valid = $true) {
  return [pscustomobject]@{
    Valid = $Valid
    Listen = '127.0.0.1'
    SocksPort = $SocksPort
    HttpPort = $HttpPort
    Socks = ('127.0.0.1:' + $SocksPort)
    Http = ('127.0.0.1:' + $HttpPort)
    SocksUrl = ('socks5h://127.0.0.1:' + $SocksPort)
    HttpUrl = ('http://127.0.0.1:' + $HttpPort)
  }
}
function Get-BezProxyInbounds($Config) {
  $inbounds = @($Config.inbounds)
  $socks = @($inbounds | Where-Object { $_.tag -ceq 'socks-in' -and $_.protocol -ceq 'socks' })
  $http = @($inbounds | Where-Object { $_.tag -ceq 'http-in' -and $_.protocol -ceq 'http' })
  if ($inbounds.Count -ne 2 -or $socks.Count -ne 1 -or $http.Count -ne 1) { throw 'invalid Bez proxy inbounds' }
  return @{ Socks = $socks[0]; Http = $http[0] }
}
function Get-BezProxyPortsFromConfig($Config) {
  $inbounds = Get-BezProxyInbounds $Config
  foreach ($inbound in @($inbounds.Socks, $inbounds.Http)) {
    if ($inbound.listen -cne '127.0.0.1') { throw 'Bez proxy must listen on IPv4 loopback' }
    if (($inbound.port -isnot [int] -and $inbound.port -isnot [long]) -or
        $inbound.port -lt 1 -or $inbound.port -gt 65535 -or $inbound.port -eq $WebPort) {
      throw 'invalid Bez proxy port'
    }
  }
  if ($inbounds.Socks.port -eq $inbounds.Http.port) { throw 'Bez proxy ports must differ' }
  return (New-BezProxyPorts ([int]$inbounds.Socks.port) ([int]$inbounds.Http.port))
}
function Get-BezProxyPorts([switch]$Required) {
  try {
    if (-not (Test-Path -LiteralPath $ConfigPath)) { throw 'missing config' }
    return (Get-BezProxyPortsFromConfig (Get-Content -LiteralPath $ConfigPath -Raw | ConvertFrom-Json))
  } catch {
    if ($Required) { throw 'Bez local proxy config is missing or invalid' }
    return (New-BezProxyPorts $BezWindowsProxyPorts.Socks $BezWindowsProxyPorts.Http $false)
  }
}
function Set-BezProxyConfigPorts($Config) {
  $inbounds = Get-BezProxyInbounds $Config
  $inbounds.Socks | Add-Member -NotePropertyName port -NotePropertyValue ([int]$BezWindowsProxyPorts.Socks) -Force
  $inbounds.Http | Add-Member -NotePropertyName port -NotePropertyValue ([int]$BezWindowsProxyPorts.Http) -Force
  foreach ($inbound in @($inbounds.Socks, $inbounds.Http)) {
    $inbound | Add-Member -NotePropertyName listen -NotePropertyValue '127.0.0.1' -Force
  }
  [void](Get-BezProxyPortsFromConfig $Config)
  return $Config
}
function Get-BezOwnedXrayProcesses {
  return @(Get-CimInstance -ClassName Win32_Process -Filter "Name = 'xray.exe'" -ErrorAction SilentlyContinue |
    Where-Object { $_.ExecutablePath -and [String]::Equals([string]$_.ExecutablePath, $XrayBin, [StringComparison]::OrdinalIgnoreCase) })
}
function Test-BezProxyReady($Ports = $null) {
  if ($null -eq $Ports) { $Ports = Get-BezProxyPorts }
  if (-not $Ports.Valid) { return $false }
  try {
    $owned = @(Get-BezOwnedXrayProcesses)
    if ($owned.Count -eq 0) { return $false }
    $listeners = @(Get-NetTCPConnection -State Listen -LocalPort @($Ports.SocksPort, $Ports.HttpPort) -ErrorAction Stop)
    foreach ($ownedProcess in $owned) {
      $bound = @($listeners | Where-Object {
        $_.OwningProcess -eq $ownedProcess.ProcessId -and $_.LocalAddress -ceq $Ports.Listen
      } | ForEach-Object { [int]$_.LocalPort })
      if ($bound -contains $Ports.SocksPort -and $bound -contains $Ports.HttpPort) {
        return ((Test-LocalPort $Ports.SocksPort) -and (Test-LocalPort $Ports.HttpPort))
      }
    }
  } catch {}
  return $false
}
function Get-BezProxyServer($Ports) {
  return ('http=' + $Ports.Http + ';https=' + $Ports.Http + ';socks=' + $Ports.Socks)
}
function Test-BezConfigCandidate([string]$Path) {
  $candidate = Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json
  $normalized = Set-BezProxyConfigPorts $candidate
  [IO.File]::WriteAllText($Path, ($normalized | ConvertTo-Json -Depth 100), (New-Object Text.UTF8Encoding($false)))
  & $XrayBin run -test -config $Path *> $null
  return ($LASTEXITCODE -eq 0)
}
function Get-BezProfileCachePath([string]$Mode) {
  if ($Mode -cnotin @('smart','all')) { throw 'invalid cached profile' }
  if (-not $BaseUrl -or -not $ConfigToken) { throw 'profile cache identity is unavailable' }
  $sha=[Security.Cryptography.SHA256]::Create()
  try { $key=([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($BaseUrl+[char]10+$ConfigToken)))).Replace('-','').ToLowerInvariant() }
  finally { $sha.Dispose() }
  return (Join-Path $AppDir ('profile-cache-'+$key+'-'+$Mode+'.json'))
}
function Save-BezProfileCache([string]$Mode) {
  $destination=Get-BezProfileCachePath $Mode
  $staging=Join-Path $AppDir ('.profile-cache-'+[Guid]::NewGuid().ToString('N'))
  try {
    Copy-Item -LiteralPath $ConfigPath -Destination $staging -ErrorAction Stop
    Move-Item -LiteralPath $staging -Destination $destination -Force -ErrorAction Stop
  } finally { Remove-Item -LiteralPath $staging -Force -ErrorAction SilentlyContinue }
}
function Test-BezTransientDownloadFailure($ErrorRecord) {
  $exception=$ErrorRecord.Exception
  while ($exception) {
    if ($exception -is [Security.Authentication.AuthenticationException]) { return $false }
    if ($exception -is [Net.WebException]) {
      if ($exception.Status -in @([Net.WebExceptionStatus]::TrustFailure,[Net.WebExceptionStatus]::SecureChannelFailure,[Net.WebExceptionStatus]::ProtocolError)) { return $false }
      if ($exception.Response) { return $false }
      if ($exception.Status -in @([Net.WebExceptionStatus]::NameResolutionFailure,[Net.WebExceptionStatus]::ConnectFailure,[Net.WebExceptionStatus]::Timeout,[Net.WebExceptionStatus]::ReceiveFailure,[Net.WebExceptionStatus]::SendFailure,[Net.WebExceptionStatus]::ConnectionClosed,[Net.WebExceptionStatus]::KeepAliveFailure)) { return $true }
    }
    if ($exception -is [Net.Sockets.SocketException] -or $exception -is [TimeoutException]) { return $true }
    $exception=$exception.InnerException
  }
  return $false
}
function Get-Config([string]$Mode, [switch]$PreferCache, [switch]$ConfirmCached, [switch]$ExplicitProfile) {
  New-Item -ItemType Directory -Path $AppDir -Force | Out-Null
  $tmp = Join-Path $AppDir ('.config.' + [Guid]::NewGuid().ToString('N') + '.json')
  try {
    $cacheReady = $false
    $downloaded = $false
    $cached = Get-BezProfileCachePath $Mode
    if ($PreferCache -and (Test-Path -LiteralPath $StatePath) -and (Test-Path -LiteralPath $cached)) {
      try {
        $savedMode = ([string](Get-Content -LiteralPath $StatePath -ErrorAction Stop | Select-Object -First 1)) -replace '^mode=', ''
        if ($savedMode -cin @('smart','all') -and $savedMode -ceq $Mode) {
          Copy-Item -LiteralPath $cached -Destination $tmp -Force -ErrorAction Stop
          $cacheReady = Test-BezConfigCandidate $tmp
        }
      } catch { $cacheReady = $false }
    }
    if (-not $cacheReady) {
      try {
        Invoke-WebRequest -UseBasicParsing -Uri ($BaseUrl + '/api/user/client-xray-config?mode=' + $Mode) -Headers @{ Authorization = 'Bearer ' + $ConfigToken } -OutFile $tmp -ErrorAction Stop -TimeoutSec 25
        $downloaded = $true
      } catch {
        if (-not $ExplicitProfile -or -not (Test-BezTransientDownloadFailure $_)) { throw }
        $cached=Get-BezProfileCachePath $Mode
        if (-not (Test-Path -LiteralPath $cached)) { throw }
        Copy-Item -LiteralPath $cached -Destination $tmp -Force -ErrorAction Stop
        if (-not (Test-BezConfigCandidate $tmp)) { throw 'cached configuration rejected by Xray' }
        if (-not $ConfirmCached) { throw 'BEZ_CONFIRM_PROFILE_CACHE' }
        $cacheReady=$true
        Write-Host ('bez: warning: using last validated configuration for '+$Mode)
      }
      if (-not $cacheReady -and -not (Test-BezConfigCandidate $tmp)) { throw ('Xray rejected the downloaded ' + $Mode + ' config') }
    }
    Initialize-BezProxyCheckpoint
    Move-Item -Path $tmp -Destination $ConfigPath -Force -ErrorAction Stop
    if ($downloaded) { try { Save-BezProfileCache $Mode } catch { Write-Host 'bez: warning: profile cache could not be saved' } }
  } finally {
    if (Test-Path $tmp) { Remove-Item $tmp -Force -ErrorAction SilentlyContinue }
  }
}
function Write-Daemon {
  $daemon = @'
# Bez Xray daemon (generated): keeps xray running and appends its log.
$ErrorActionPreference = 'SilentlyContinue'
$base = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
$xray = Join-Path (Join-Path $base 'bin') 'xray.exe'
$config = Join-Path $base 'config.json'
$log = Join-Path $base 'bez.log'
$err = Join-Path $base 'bez-err.log'
while ($true) {
  & $xray run -config $config 1>> $log 2>> $err
  Start-Sleep -Seconds 2
}
'@
  Set-Content -Path $DaemonPath -Value $daemon -Encoding ASCII
}
function Set-Autostart {
  $daemonCmd = 'powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "' + $DaemonPath + '"'
  New-ItemProperty -Path $RunKey -Name $RunKeyName -Value $daemonCmd -PropertyType String -Force | Out-Null
}
function Remove-Autostart {
  Remove-ItemProperty -Path $RunKey -Name $RunKeyName -ErrorAction SilentlyContinue
}
function Stop-Daemon {
  Get-CimInstance -ClassName Win32_Process -Filter "Name = 'powershell.exe'" -ErrorAction SilentlyContinue |
    Where-Object { $_.CommandLine -and $_.CommandLine.Contains('bez-daemon.ps1') } |
    ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
}
function Stop-XrayProcess {
  Get-BezOwnedXrayProcesses |
    ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
}
function Start-Xray {
  Write-Daemon
  Stop-Daemon
  Stop-XrayProcess
  Start-Process -FilePath 'powershell.exe' -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-WindowStyle', 'Hidden', '-File', ('"' + $DaemonPath + '"')) -WindowStyle Hidden
}
function Test-LocalPort([int]$Port) {
  $client = New-Object Net.Sockets.TcpClient
  try {
    $async = $client.BeginConnect('127.0.0.1', $Port, $null, $null)
    if ($async.AsyncWaitHandle.WaitOne(500)) {
      $client.EndConnect($async) | Out-Null
      return $true
    }
    return $false
  } catch { return $false } finally { $client.Close() }
}
function Wait-Proxy {
  for ($i = 0; $i -lt 40; $i++) {
    if (Test-BezProxyReady) { return $true }
    Start-Sleep -Milliseconds 250
  }
  Write-Host 'bez: Xray did not open local proxy ports; see bez logs'
  return $false
}
function Invoke-WinInetRefresh {
  if (-not ($script:WinInetType)) {
    $script:WinInetType = Add-Type -Namespace Bez -Name WinInet -MemberDefinition '[DllImport("wininet.dll", SetLastError=true)] public static extern bool InternetSetOption(IntPtr hInternet, int dwOption, IntPtr lpBuffer, int dwBufferLength);' -PassThru
  }
  [void]$script:WinInetType::InternetSetOption([IntPtr]::Zero, 95, [IntPtr]::Zero, 0)
  [void]$script:WinInetType::InternetSetOption([IntPtr]::Zero, 37, [IntPtr]::Zero, 0)
}
function Get-SystemProxySnapshot {
  try {return Get-BezNativeProxySnapshot}
  catch {
    $item=Get-ItemProperty -Path $InternetSettings -ErrorAction SilentlyContinue
    return [ordered]@{Flags=$null;ProxyEnable=[int]$item.ProxyEnable;ProxyServer=[string]$item.ProxyServer;AutoConfigURL=[string]$item.AutoConfigURL;ProxyOverride=[string]$item.ProxyOverride}
  }
}
function Test-SystemProxySnapshot($Left, $Right) {
  if ($null -eq $Left -or $null -eq $Right) { return $false }
  if ([int]$Left.ProxyEnable -ne [int]$Right.ProxyEnable) { return $false }
  if ($null -ne $Left.Flags -and $null -ne $Right.Flags -and [int]$Left.Flags -ne [int]$Right.Flags) { return $false }
  foreach ($name in @('ProxyServer', 'AutoConfigURL', 'ProxyOverride')) {
    if (-not [String]::Equals([string]$Left.$name, [string]$Right.$name, [StringComparison]::Ordinal)) { return $false }
  }
  return $true
}
function Write-ProxySnapshot($Snapshot) {
  $next=$ProxyStatePath+'.'+[Guid]::NewGuid().ToString('N')+'.tmp'
  try {
    $bytes=[Text.UTF8Encoding]::new($false).GetBytes(($Snapshot|ConvertTo-Json -Depth 8))
    $file=[IO.File]::Open($next,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try{$file.Write($bytes,0,$bytes.Length);$file.Flush($true)}finally{$file.Dispose()}
    if(Test-Path -LiteralPath $ProxyStatePath){[IO.File]::Replace($next,$ProxyStatePath,[NullString]::Value)}
    else{[IO.File]::Move($next,$ProxyStatePath)}
  } finally {if(Test-Path -LiteralPath $next){Remove-Item -LiteralPath $next -Force}}
}
function Initialize-BezProxyCheckpoint {
  if (-not $ProxyStatePath -or -not (Test-Path -LiteralPath $ProxyStatePath)) { return }
  try {
    $snapshot=Get-Content -LiteralPath $ProxyStatePath -Raw -Encoding UTF8|ConvertFrom-Json
    $current=Get-SystemProxySnapshot
    if ($null -eq $current.Flags) {return}
    if ($null -ne $snapshot.applied) {
      if ($null -ne $snapshot.applied.Flags -or -not (Test-SystemProxySnapshot $current $snapshot.applied)) {return}
    } else {
      $ports=Get-BezProxyPorts
      if (-not (Test-BezManagedProxy $ports) -or -not (Test-BezProxyReady $ports)) {return}
    }
    # Older Bez never changed WPAD. Carry its still-current bit into the old baseline.
    $flags=([int]$current.Flags -band (-8)) -bor 1 -bor $(if($snapshot.ProxyEnable){2}else{0}) -bor $(if($snapshot.AutoConfigURL){4}else{0})
    $snapshot|Add-Member -NotePropertyName Flags -NotePropertyValue $flags -Force
    $snapshot|Add-Member -NotePropertyName applied -NotePropertyValue $current -Force
    Write-ProxySnapshot $snapshot
  } catch {}
}
function Save-ProxySnapshot {
  $current = Get-SystemProxySnapshot
  if (Test-Path -LiteralPath $ProxyStatePath) {
    try {
      $snapshot = Get-Content -LiteralPath $ProxyStatePath -Raw -Encoding UTF8 | ConvertFrom-Json
      if (Test-SystemProxySnapshot $current $snapshot.applied) { return }
    } catch {}
  }
  Write-ProxySnapshot $current
}
function Enable-SystemProxy {Set-BezProxyMode 'global'}
function Restore-SystemProxy {
  if (-not (Test-Path -LiteralPath $ProxyStatePath)) { return }
  $snapshot = $null
  try { $snapshot = Get-Content -LiteralPath $ProxyStatePath -Raw -Encoding UTF8 | ConvertFrom-Json } catch {}
  $current=Get-SystemProxySnapshot
  if ($snapshot -and $snapshot.applied -and $null -ne $snapshot.applied.Flags -and $null -eq $current.Flags) {throw 'Windows native proxy settings are unavailable; restore is pending'}
  if ($null -eq $snapshot -or -not (Test-SystemProxySnapshot $current $snapshot.applied)) {
    Remove-Item -LiteralPath $ProxyStatePath -Force -ErrorAction SilentlyContinue
    return
  }
  Set-BezNativeProxySnapshot $snapshot
  if (-not (Test-SystemProxySnapshot (Get-SystemProxySnapshot) $snapshot)) {throw 'Previous Windows proxy settings were not restored'}
  Remove-Item -LiteralPath $ProxyStatePath -Force -ErrorAction SilentlyContinue
  Invoke-WinInetRefresh
}
function Activate-Bez([string]$Mode) {
  if (-not (Test-Installed) -and -not (Test-Path -LiteralPath $XrayBin)) { Die 'run bez install first' }
  Get-Config $Mode -PreferCache
  Set-Content -Path $StatePath -Value ('mode=' + $Mode) -Encoding ASCII
  Set-Autostart
  Start-Xray
  if (-not (Wait-Proxy)) {
    Remove-Autostart
    Stop-Daemon
    Stop-XrayProcess
    Restore-SystemProxy
    Die 'Xray failed to start; previous Windows proxy settings restored'
  }
  Apply-BezConnection
  Write-Host ('bez: ' + $Mode + ' enabled (Windows user proxy, no admin)')
}
function Get-BezInstallRunValue([string]$Name) {
  if (-not (Test-Path -LiteralPath $RunKey)) { return @{exists=$false;value=$null;kind='String'} }
  $key=Get-Item -LiteralPath $RunKey -ErrorAction Stop
  try {
    $exists=$key.GetValueNames() -contains $Name
    if (-not $exists) { return @{exists=$false;value=$null;kind='String'} }
    return @{exists=$true;value=$key.GetValue($Name,$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames);kind=$key.GetValueKind($Name).ToString()}
  } finally { $key.Dispose() }
}
function New-BezInstallRunCheckpoint {
  $daemonCommand='powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "'+$DaemonPath+'"'
  $trayCommand='powershell.exe -NoProfile -ExecutionPolicy Bypass -STA -WindowStyle Hidden -File "'+$CliPath+'" tray-serve'
  return @(
    @{name=$RunKeyName;component='vpn';before=(Get-BezInstallRunValue $RunKeyName);applied=$daemonCommand},
    @{name=$TrayRunKeyName;component='tray';before=(Get-BezInstallRunValue $TrayRunKeyName);applied=$trayCommand}
  )
}
function Restore-BezInstallRunCheckpoint($Checkpoint,[switch]$Vpn,[switch]$Tray) {
  foreach ($entry in @($Checkpoint)) {
    if (($entry.component -ceq 'vpn' -and -not $Vpn) -or ($entry.component -ceq 'tray' -and -not $Tray)) { continue }
    $current=Get-BezInstallRunValue $entry.name
    if (-not $current.exists -or $current.kind -cne 'String' -or $current.value -cne $entry.applied) { continue }
    if ($entry.before.exists) { [void](New-ItemProperty -LiteralPath $RunKey -Name $entry.name -Value $entry.before.value -PropertyType $entry.before.kind -Force -ErrorAction Stop) }
    else { Remove-ItemProperty -LiteralPath $RunKey -Name $entry.name -ErrorAction Stop }
  }
}
function Install-Bez {
  Test-Windows
  [void](New-Item -ItemType Directory -Path $AppDir -Force)
  $installed=Test-Installed
  $wasRunning=Test-BezOwnedXray
  $wasManaged=Test-BezManagedProxy
  $wasSmartDns=[bool](Get-BezSmartDnsState).running
  $wasProxyOwned=Test-BezOwnedProxyCheckpoint
  $mode=Get-Mode
  if (-not $installed -and $wasRunning) { throw 'existing connection has an incomplete installation; no files have been changed' }
  $hadCli=Test-Path -LiteralPath $CliPath
  $hadXray=Test-Path -LiteralPath $XrayBin
  if ($hadXray -and -not (Test-BezInstallXray)) { throw 'existing Xray is unavailable; installation files have not been changed' }
  $checkpoint=New-BezInstallCheckpoint @($ConfigPath,$StatePath,$ConnectionPath,$DaemonPath)
  $cliCheckpoint=$null; $runCheckpoint=$null; $uiChanged=$false; $newRuntime=$false; $keep=$false
  try {
    $runCheckpoint=New-BezInstallRunCheckpoint
    [IO.File]::WriteAllText((Join-Path $checkpoint.directory 'autostart.json'),($runCheckpoint|ConvertTo-Json -Depth 5),[Text.UTF8Encoding]::new($false))
    if ($installed) {
      # Publish the verified current candidate under a rollback checkpoint before
      # profile refresh can request its privileged Smart DNS setup (including IEX).
      $cliCheckpoint=Install-Cli -KeepBackup
      Set-BezProfile $mode -Refresh
    } else {
      if (-not $hadXray) { Get-Xray }
      Get-Config 'smart'
      Set-Content -LiteralPath $StatePath -Value 'mode=smart' -Encoding ASCII -ErrorAction Stop
      Set-Content -LiteralPath $ConnectionPath -Value 'global' -Encoding ASCII -ErrorAction Stop
    }
    if (-not $installed) {
      $cliCheckpoint=Install-Cli -KeepBackup
      $newRuntime=$true
      Set-Autostart
      Start-Xray
      if (-not (Wait-Proxy)) { throw 'new Xray process is not ready' }
      Apply-BezConnection
    }
    $uiChanged=$true
    Restart-BezInstallUi
    Write-Host ('bez: installed; profile '+(Get-Mode)+$(if(Test-BezOwnedXray){'; connection '+(Get-BezDesiredConnection)}else{'; connection remains off'}))
    Write-Host 'bez: run bez web for the local dashboard'
  } catch {
    $applyFailure=$_
    $rollbackFailures=@()
    if ($null -ne $cliCheckpoint) {
      try { Restore-BezInstallCheckpoint $cliCheckpoint }
      catch { $rollbackFailures+=($_.Exception.Message) }
    }
    if ($newRuntime) {
      try { Stop-BezSmartDns; Stop-Daemon; Stop-XrayProcess; Restore-SystemProxy }
      catch { $rollbackFailures+=('stop new connection: '+$_.Exception.Message) }
    }
    $configChanged=$false
    try {
      $saved=$checkpoint.files[0]
      $configChanged=($saved.existed -ne (Test-Path -LiteralPath $ConfigPath))
      if ($saved.existed -and -not $configChanged) { $configChanged=((Get-FileHash -LiteralPath $saved.saved -Algorithm SHA256).Hash -cne (Get-FileHash -LiteralPath $ConfigPath -Algorithm SHA256).Hash) }
      Restore-BezInstallCheckpoint $checkpoint
      if ($wasRunning -and ($configChanged -or -not (Test-BezProxyReady))) {
        Stop-BezSmartDns
        Start-Xray
        if (-not (Wait-Proxy)) { throw 'previous Xray process is not ready' }
        if ($wasSmartDns) {
          $null=Start-BezSmartDns
          if($wasProxyOwned){Enable-BezDirectSystemProxy}
        } elseif ($wasManaged -and $wasProxyOwned) {Enable-SystemProxy}
      }
      if (-not $hadXray -and (Test-Path -LiteralPath $XrayBin)) { Remove-Item -LiteralPath $XrayBin -Force -ErrorAction Stop }
    } catch { $rollbackFailures+=('connection rollback: '+$_.Exception.Message) }
    if ($uiChanged) {
      try { if ($hadCli) { Restart-BezInstallUi } else { Stop-BezInstallUi } }
      catch { $rollbackFailures+=('previous dashboard: '+$_.Exception.Message) }
    }
    if ($null -ne $runCheckpoint) {
      try { Restore-BezInstallRunCheckpoint $runCheckpoint -Vpn:$newRuntime -Tray:$uiChanged }
      catch { $rollbackFailures+=('autostart rollback: '+$_.Exception.Message) }
    }
    if ($rollbackFailures.Count -gt 0) {
      $keep=$true
      $locations=$checkpoint.directory
      if ($null -ne $cliCheckpoint) { $locations+='; '+$cliCheckpoint.directory }
      throw ('installation failed: '+$applyFailure.Exception.Message+'; rollback failed: '+($rollbackFailures -join '; ')+'; backups retained in '+$locations)
    }
    throw $applyFailure
  } finally {
    if (-not $keep) { Remove-BezInstallCheckpoint $cliCheckpoint; Remove-BezInstallCheckpoint $checkpoint }
  }
}
function Update-Bez {
  Test-Windows
  if (-not (Test-Installed)) { Die 'run bez install first' }
  $mode = Get-Mode
  $wasRunning = Test-BezOwnedXray
  Get-Config $mode
  if (-not $wasRunning) { Write-Host 'bez: config updated; connection remains off'; return }
  Start-Xray
  if (-not (Wait-Proxy)) {
    Remove-Autostart
    Stop-Daemon
    Stop-XrayProcess
    Restore-SystemProxy
    Die 'Xray failed to start; previous Windows proxy settings restored'
  }
  Apply-BezConnection
  Write-Host ('bez: ' + $mode + ' config updated')
}
function Off-Bez {
  Test-Windows
  Initialize-BezProxyCheckpoint
  Stop-BezSmartDns
  Restore-SystemProxy
  Remove-Autostart
  Stop-Daemon
  Stop-XrayProcess
  Write-Host 'bez: off; previous Windows proxy settings restored'
}
function Status-Bez {
  Test-Windows
  $state = Get-BezDesktopState
  if ($state.running) { Write-Host 'bez: running' } else { Write-Host 'bez: off' }
  Write-Host ('version: ' + $state.clientVersion)
  Write-Host ('mode: ' + $state.routing.mode)
  Write-Host ('connection: ' + $state.connection)
  Write-Host ('xray: ' + $XrayBin)
  Write-Host ('socks: ' + $state.proxy.socks)
  Write-Host ('http: ' + $state.proxy.http)
  Write-Host ('web: http://127.0.0.1:' + $WebPort + '/' + $(if (Test-LocalPort $WebPort) { ' (running)' } else { '' }))
  Write-Host ('system proxy state: ' + $(if ($state.proxyManaged) { 'managed' } else { 'not-managed' }))
  Write-Host 'note: rootless mode uses the Windows user proxy; apps that ignore it need app-specific setup'
}
function Logs-Bez {
  $found = $false
  foreach ($file in @($LogPath, $ErrLogPath, $WebLogPath)) {
    if (Test-Path $file) {
      $found = $true
      Write-Host ('--- ' + $file)
      Get-Content -Path $file -Tail 100
    }
  }
  if (-not $found) { Write-Host 'bez: no log yet' }
}
function Proxy-Bez {
  $ports = Get-BezProxyPorts
  Write-Host ('$env:HTTP_PROXY=''{0}''' -f $ports.HttpUrl)
  Write-Host ('$env:HTTPS_PROXY=''{0}''' -f $ports.HttpUrl)
  Write-Host ('$env:ALL_PROXY=''{0}''' -f $ports.SocksUrl)
}
function Unproxy-Bez {
  Write-Host 'Remove-Item Env:HTTP_PROXY, Env:HTTPS_PROXY, Env:ALL_PROXY -ErrorAction SilentlyContinue'
}

function Send-BezResponse($Stream, [int]$Code, [string]$ContentType, [byte[]]$Body) {
  $statusText = switch ($Code) {
    200 { 'OK' }
    400 { 'Bad Request' }
    403 { 'Forbidden' }
    404 { 'Not Found' }
    405 { 'Method Not Allowed' }
    409 { 'Conflict' }
    default { 'OK' }
  }
  $head = 'HTTP/1.1 ' + $Code + ' ' + $statusText + [char]13 + [char]10 +
    'Content-Type: ' + $ContentType + [char]13 + [char]10 +
    'Content-Length: ' + $Body.Length + [char]13 + [char]10 +
    'Cache-Control: no-store' + [char]13 + [char]10 +
    'Connection: close' + [char]13 + [char]10 + [char]13 + [char]10
  $headBytes = [Text.Encoding]::ASCII.GetBytes($head)
  $Stream.Write($headBytes, 0, $headBytes.Length)
  if ($Body.Length -gt 0) { $Stream.Write($Body, 0, $Body.Length) }
  $Stream.Flush()
}
function Send-BezJson($Stream, [int]$Code, $Object) {
  $json = $Object | ConvertTo-Json -Compress -Depth 32
  $bytes = [Text.Encoding]::UTF8.GetBytes($json)
  Send-BezResponse $Stream $Code 'application/json; charset=utf-8' $bytes
}
function Read-BezRequest($Stream) {
  $crlf2 = -join ([char[]](13, 10, 13, 10))
  $buffer = New-Object Byte[] 4096
  $bytes = New-Object System.Collections.Generic.List[byte]
  $headerText = $null
  while ($null -eq $headerText) {
    $read = $Stream.Read($buffer, 0, $buffer.Length)
    if ($read -le 0) { return $null }
    if ($bytes.Count + $read -gt 1048576) { throw 'request too large' }
    for ($i = 0; $i -lt $read; $i++) { $bytes.Add($buffer[$i]) }
    $text = [Text.Encoding]::ASCII.GetString($bytes.ToArray())
    $at = $text.IndexOf($crlf2)
    if ($at -ge 0) { $headerText = $text.Substring(0, $at); $bodyOffset = $at + 4 }
  }
  $lines = $headerText -split ([String]::Concat([char]13, [char]10))
  $parts = $lines[0] -split ' '
  $headers = @{}
  for ($i = 1; $i -lt $lines.Count; $i++) {
    $colon = $lines[$i].IndexOf(':')
    if ($colon -gt 0) { $headers[$lines[$i].Substring(0, $colon).Trim().ToLower()] = $lines[$i].Substring($colon + 1).Trim() }
  }
  $body = ''
  $length = 0
  if ($headers.ContainsKey('content-length')) { [void][int]::TryParse($headers['content-length'], [ref]$length) }
  if ($length -lt 0 -or $length -gt 1048576) { throw 'request too large' }
  if ($length -gt 0) {
    while ($bytes.Count -lt ($bodyOffset + $length)) {
      $read = $Stream.Read($buffer, 0, $buffer.Length)
      if ($read -le 0) { break }
      for ($i = 0; $i -lt $read; $i++) { $bytes.Add($buffer[$i]) }
    }
    $bodyBytes = $bytes.GetRange($bodyOffset, [Math]::Min($length, $bytes.Count - $bodyOffset)).ToArray()
    $body = [Text.Encoding]::UTF8.GetString($bodyBytes)
  }
  $path = $parts[1]
  $question = $path.IndexOf('?')
  if ($question -ge 0) { $path = $path.Substring(0, $question) }
  return @{ method = $parts[0]; path = $path; headers = $headers; body = $body }
}
function Invoke-BezCli([string[]]$BezArgs) {
  $output = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $CliPath @BezArgs 2>&1
  return @{ code = $LASTEXITCODE; output = ([string]($output -join [char]10)) }
}
function Get-DashboardHtml {
  $html = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($DashboardHtmlB64))
  return $html.Replace('__BEZ_CSRF__', $script:WebCsrf)
}
function Get-PacText {
  $ports = Get-BezProxyPorts
  $template = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('__BEZ_PAC_B64__'))
  return $template.Replace('__BEZ_HTTP_PORT__', [string]$ports.HttpPort)
}

function Invoke-BezQuickSetup {
  $ports=Get-BezProxyPorts
  if (-not (Test-BezProxyReady $ports)) { return @{outcome='limited';message='Local Bez proxy is not running. Enable a connection first.';checks=@()} }
  $changed=$false
  $diagnostics=Get-BezProxyDiagnostics
  if ((Get-BezDesiredConnection) -eq 'global' -and ((-not (Test-BezManagedProxy $ports)) -or $diagnostics.pac -ne 'off')) {
    Enable-SystemProxy
    $changed=$true
  }
  $report=Invoke-TelegramCheck
  $diagnostics=Get-BezProxyDiagnostics
  if ($diagnostics.conflict) { return @{outcome='limited';message='PAC/WPAD conflict remains. Explicit Xray probes do not prove browser routing.';checks=$report.checks;proxyDiagnostics=$diagnostics} }
  return @{outcome=$(if($report.ok){if($changed){'repaired'}else{'healthy'}}else{'limited'});message=$report.detail;checks=$report.checks;proxyDiagnostics=$diagnostics}
}
# Public, anonymous connectivity checks. A 401 from the models endpoint is
# expected without credentials; a 403 is an HTTP rejection, not a TCP timeout.
function Invoke-BezServiceProbe($Probe, [string]$Path, $Ports) {
  $code=0; $timer=[Diagnostics.Stopwatch]::StartNew()
  try {
    $options=@{UseBasicParsing=$true;Uri=$Probe.url;Method='Get';MaximumRedirection=0;TimeoutSec=8;ErrorAction='Stop'}
    if ($Path -eq 'xray') { $options.Proxy=$Ports.HttpUrl }
    $response=Invoke-WebRequest @options
    $code=[int]$response.StatusCode
  } catch {
    if ($_.Exception.Response) { $code=[int]$_.Exception.Response.StatusCode }
  } finally { $timer.Stop() }
  $classification=if ($Probe.codes -contains $code) {'expected'} elseif ($code -eq 403) {'forbidden'} elseif ($code -eq 0) {'no_http_response'} else {'unexpected_http_status'}
  return @{id=$Probe.id;path=$Path;httpCode=$code;reachable=($classification -eq 'expected');classification=$classification;latencyMs=[int]$timer.ElapsedMilliseconds}
}
function Invoke-TelegramCheck {
  $ports=Get-BezProxyPorts
  if (-not (Test-BezProxyReady $ports)) { return @{ok=$false;code=0;error='owned_proxy_unavailable';checks=@()} }
  $checks=@()
  $probes=@(
    @{id='telegram';url='https://t.me/';codes=@(200,301,302,303,307,308)},
    @{id='chatgpt';url='https://chatgpt.com/robots.txt';codes=@(200)},
    @{id='openai';url='https://api.openai.com/v1/models';codes=@(401)}
  )
  foreach ($probe in $probes) { $checks+=Invoke-BezServiceProbe $probe 'xray' $ports }
  # Test what a normal Windows process sees independently from the explicit
  # proxy. This does not impersonate Codex or use any account credentials.
  if ((Get-BezDesiredConnection) -eq 'global') {
    foreach ($probe in $probes) {
      if ($probe.id -in @('chatgpt','openai')) { $checks+=Invoke-BezServiceProbe $probe 'process-default' $ports }
    }
  }
  $ok=@($checks | Where-Object { -not $_.reachable }).Count -eq 0
  $mismatch=$false
  foreach ($id in @('chatgpt','openai')) {
    $explicit=@($checks | Where-Object { $_.id -eq $id -and $_.path -eq 'xray' -and $_.reachable })
    $default=@($checks | Where-Object { $_.id -eq $id -and $_.path -eq 'process-default' -and -not $_.reachable })
    if ($explicit.Count -and $default.Count) { $mismatch=$true }
  }
  $detail=if ($mismatch) {'Xray works, but the Windows process-default path failed. Check application proxy settings.'}
    elseif ($ok) {'Public HTTPS probes passed. Codex authentication and WebSocket streaming are not tested.'}
    else {'One or more public HTTPS probes failed. Inspect the service and path HTTP codes.'}
  return @{ok=$ok;code=$checks[0].httpCode;checks=$checks;detail=$detail;pathMismatch=$mismatch;codexSession='not_tested';webSocket='not_tested'}
}
function Test-BezHostsTarget([string]$Ip) {
  try {
    $status = & curl.exe -4 --noproxy '*' --silent --show-error --connect-timeout 4 --max-time 9 --resolve ('chatgpt.com:443:'+$Ip) --output NUL --write-out '%{http_code}' '__BEZ_HOSTS_PROBE_URL__' 2>$null
    $code=$LASTEXITCODE
  } catch { return $false }
  if ($code -in @(51,58,59,60,77,83,90,91)) { throw 'TLS certificate verification failed; hosts unchanged' }
  return ($code -eq 0 -and ([string]$status -match '^[23][0-9][0-9]$'))
}
function Get-BezHostsAddress([string]$Target) {
  if (-not (Test-Path -LiteralPath $ConfigPath)) { throw 'hosts requires a downloaded subscription configuration' }
  $config = Get-Content -LiteralPath $ConfigPath -Raw | ConvertFrom-Json
  foreach ($outbound in @($config.outbounds)) {
    $tag = [string]$outbound.tag
    $matches = switch ($Target) {
      'vpn2' { $tag -match '(^|[-_.])(vpn2|de)([-_.]|$)' }
      'vusa' { $tag -match '(^|[-_.])(vusa|us)([-_.]|$)' }
      'fin'  { $tag -match '(^|[-_.])(fin|fi|finland)([-_.]|$)' }
      default { $false }
    }
    if (-not $matches) { continue }
    $ip = if ($outbound.settings.vnext) { [string]$outbound.settings.vnext[0].address }
      elseif ($outbound.settings.address) { [string]$outbound.settings.address }
      else { [string]$outbound.server }
    if ($ip -match '^(?:[0-9]{1,3}[.]){3}[0-9]{1,3}$' -and $ip -notmatch '^192[.]0[.]2[.]') { return $ip }
  }
  throw ('subscription has no public IPv4 address for hosts edge: ' + $Target)
}
function Set-BezHosts([string]$Target,[switch]$AcceptUnverified) {
  $selected = @($BezHostsPolicy.targets | Where-Object { $_.id -ceq $Target })
  if ($Target -ne 'off' -and $selected.Count -ne 1) { throw 'invalid hosts target' }
  if ($Target -eq 'off') {
    $ip = ''
  } else {
    try { $ip = Get-BezHostsAddress $Target }
    catch {
      if (-not $AcceptUnverified) { return (Get-BezConfirmationResponse 'hosts-unverified') }
      throw
    }
  }
  $unverified=$false
  if ($Target -ne 'off' -and -not (Test-BezHostsTarget $ip)) {
    if (-not $AcceptUnverified) { return (Get-BezConfirmationResponse 'hosts-unverified') }
    $unverified=$true
  }
  $domains = @($BezHostsPolicy.domains)
  $job = Join-Path $env:TEMP ('bez-hosts-' + [Guid]::NewGuid().ToString('N') + '.ps1')
  $result = Join-Path $env:TEMP ('bez-hosts-' + [Guid]::NewGuid().ToString('N') + '.txt')
  $script = '$ErrorActionPreference="Stop"' + [Environment]::NewLine +
    '$hosts="$env:SystemRoot\System32\drivers\etc\hosts"' + [Environment]::NewLine +
    '$begin="# >>> bez xray sni hosts >>>"; $end="# <<< bez xray sni hosts <<<"' + [Environment]::NewLine +
    '$content=@(); try { $content=@(Get-Content -LiteralPath $hosts -ErrorAction Stop) } catch [System.Management.Automation.ItemNotFoundException] {}; $out=@(); $inside=$false; foreach($line in $content){ if($line -eq $begin){$inside=$true;continue}; if($line -eq $end){$inside=$false;continue}; if(-not $inside){$out+=$line} }' + [Environment]::NewLine +
    $(if ($Target -eq 'off') { '' } else { '$out+=$begin; $out+="# Bez Xray SNI edge: ' + $Target + '"; ' + (($domains | ForEach-Object { '$out+="' + $ip + ' ' + $_ + '"' }) -join '; ') + '; $out+=$end' }) + [Environment]::NewLine +
    'Set-Content -LiteralPath $hosts -Value $out -Encoding ASCII; ipconfig /flushdns | Out-Null; Set-Content -LiteralPath "' + $result.Replace('\','\\') + '" -Value "hosts ' + $Target + ' applied" -Encoding ASCII'
  Set-Content -LiteralPath $job -Value $script -Encoding UTF8
  try {
    $process = Start-Process -FilePath 'powershell.exe' -Verb RunAs -Wait -PassThru -ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-File',('"' + $job + '"'))
    if ($process.ExitCode -ne 0) { throw 'UAC hosts command failed or was cancelled' }
    $message=(Get-Content -LiteralPath $result -Raw -ErrorAction Stop).Trim()
    if ($unverified) { return ($message+'; warning: target HTTPS verification did not pass') }
    return $message
  } finally { Remove-Item -LiteralPath $job,$result -Force -ErrorAction SilentlyContinue }
}
function Get-BezHostsPreview {
  $begin = '# >>> bez xray sni hosts >>>'; $end = '# <<< bez xray sni hosts <<<'
  $current = @(); $inside = $false
  try { foreach ($line in (Get-Content -LiteralPath "$env:SystemRoot\System32\drivers\etc\hosts" -ErrorAction Stop)) { if ($line -eq $begin) { $inside = $true }; if ($inside) { $current += $line }; if ($line -eq $end) { $inside = $false } } } catch [System.Management.Automation.ItemNotFoundException] {} catch { throw ('cannot read hosts: ' + $_.Exception.Message) }
  $domains = @($BezHostsPolicy.domains)
  $render = { param($target, $ip) (@($begin, ('# OpenAI/Claude via ' + $target + ' Xray SNI edge')) + @($domains | ForEach-Object { $ip + ' ' + $_ }) + @($end)) -join [Environment]::NewLine }
  $result=@{current=($current -join [Environment]::NewLine);targets=@()}
  foreach ($target in $BezHostsPolicy.targets) {
    $block=& $render $target.id $target.ip
    $result[$target.id]=$block
    $result.targets+=@{id=$target.id;label=$target.label;preview=$block}
  }
  return $result
}
function Handle-BezClient($Client) {
  $Client.ReceiveTimeout = 2000
  $stream = $Client.GetStream()
  $request = Read-BezRequest $stream
  if ($null -eq $request) { return }
  $method = [string]$request.method
  $path = [string]$request.path
  $requestHost=[string]$request.headers['host']
  $allowedHosts=@(('127.0.0.1:' + $WebPort),('localhost:' + $WebPort))
  if ($allowedHosts -notcontains $requestHost) { Send-BezJson $stream 403 @{error='Host rejected';code='host_rejected'}; return }
  $requestOrigin=[string]$request.headers['origin']
  if ($requestOrigin -and @(('http://127.0.0.1:' + $WebPort),('http://localhost:' + $WebPort)) -notcontains $requestOrigin) { Send-BezJson $stream 403 @{error='Origin rejected';code='origin_rejected'}; return }
  if ($method -eq 'POST' -and [string]$request.headers['x-bez-csrf'] -cne $script:WebCsrf) { Send-BezJson $stream 403 @{error='Page session expired';code='csrf_mismatch'}; return }
  if ($path -eq '/') {
    if ($method -ne 'GET') { Send-BezJson $stream 405 @{ error = 'method not allowed' }; return }
    $html = Get-DashboardHtml
    Send-BezResponse $stream 200 'text/html; charset=utf-8' ([Text.Encoding]::UTF8.GetBytes($html))
    return
  }
  if ($path -eq '/proxy.pac') {
    Send-BezResponse $stream 200 'application/x-ns-proxy-autoconfig' ([Text.Encoding]::ASCII.GetBytes((Get-PacText)))
    return
  }
  if ($path -eq '/api/status' -or $path -eq '/api/v1/state') {
    if ($method -ne 'GET') { Send-BezJson $stream 405 @{error='method not allowed'}; return }
    Send-BezJson $stream 200 (Get-BezDesktopState)
    return
  }
  if ($path -eq '/api/v1/session') {
    if ($method -ne 'GET') { Send-BezJson $stream 405 @{error='method not allowed'}; return }
    Send-BezJson $stream 200 @{csrfToken=$script:WebCsrf}
    return
  }
  if ($path -eq '/api/v1/contract') {
    if ($method -ne 'GET') { Send-BezJson $stream 405 @{error='method not allowed'}; return }
    Send-BezJson $stream 200 $BezDesktopContract
    return
  }
  if ($path -eq '/api/quick-setup') {
    if ($method -ne 'POST') { Send-BezJson $stream 405 @{error='method not allowed'}; return }
    try {
      $result=Invoke-BezQuickSetup
      Send-BezJson $stream 200 $result
    } catch { Send-BezJson $stream 400 @{error='Bez quick setup failed'} }
    return
  }
  if ($path -eq '/api/support-settings') {
    if ($method -ne 'POST') { Send-BezJson $stream 405 @{error='method not allowed'}; return }
    try {
      $payload=$request.body | ConvertFrom-Json
      Set-BezSupportSettings $payload
      Send-BezJson $stream 200 @{support=(Get-BezSupportSettings)}
    } catch { Send-BezJson $stream 400 @{error='Invalid support setting'} }
    return
  }
  if ($path -eq '/api/v1/actions') {
    if ($method -ne 'POST') { Send-BezJson $stream 405 @{error='method not allowed'}; return }
    try {
      if (-not ([string]$request.body).TrimStart().StartsWith('{')) { throw 'JSON object required' }
      $payload=$request.body | ConvertFrom-Json
    } catch { Send-BezJson $stream 400 @{error='JSON object required';code='invalid_action'}; return }
    $validation=Get-BezDesktopActionError (Get-BezDesktopState) $payload
    if ($validation) { Send-BezJson $stream 400 @{error=$validation;code=$validation}; return }
    try {
      $result=Invoke-BezDesktopAction $payload
      $code=if ($result.code -ceq 'confirmation_required') {409} else {200}
      Send-BezJson $stream $code $result
    } catch { Send-BezJson $stream 400 @{ok=$false;error=$_.Exception.Message} }
    return
  }
  if ($path -eq '/api/hosts-preview') {
    if ($method -ne 'GET') { Send-BezJson $stream 405 @{ error = 'method not allowed' }; return }
    try { Send-BezJson $stream 200 (Get-BezHostsPreview) } catch { Send-BezJson $stream 400 @{ error = $_.Exception.Message } }
    return
  }
  if ($path -eq '/api/profile' -or $path -eq '/api/off' -or $path -eq '/api/update' -or $path -eq '/api/check' -or $path -eq '/api/hosts') {
    if ($method -ne 'POST') { Send-BezJson $stream 405 @{ error = 'method not allowed' }; return }
    $token = [string]$request.headers['x-bez-csrf']
    if ($path -eq '/api/check') {
      Send-BezJson $stream 200 (Invoke-TelegramCheck)
      return
    }
    if ($path -eq '/api/hosts') {
      try {
        $parsed=$request.body | ConvertFrom-Json
        $detail=Set-BezHosts ([string]$parsed.target)
        if ($detail -is [Collections.IDictionary] -and $detail.code -ceq 'confirmation_required') { Send-BezJson $stream 409 $detail }
        else { Send-BezJson $stream 200 @{ok=$true;detail=$detail} }
      }
      catch { Send-BezJson $stream 400 @{ error = $_.Exception.Message } }
      return
    }
    if ($path -eq '/api/profile') {
      $parsed = $null
      try { $parsed = $request.body | ConvertFrom-Json } catch {}
      $profile = if ($parsed) { [string]$parsed.profile } else { '' }
      if ($profile -ne 'smart' -and $profile -ne 'all') { Send-BezJson $stream 400 @{ error = 'profile must be smart or all' }; return }
      $result = Invoke-BezCli @($profile)
      Send-BezJson $stream 200 @{ ok = ($result.code -eq 0); detail = $result.output }
      return
    }
    if ($path -eq '/api/off') {
      $result = Invoke-BezCli @('off')
      Send-BezJson $stream 200 @{ ok = ($result.code -eq 0); detail = $result.output }
      return
    }
    $result = Invoke-BezCli @('update')
    Send-BezJson $stream 200 @{ ok = ($result.code -eq 0); detail = $result.output }
    return
  }
  Send-BezJson $stream 404 @{ error = 'not found' }
}
function Start-WebServe {
  $script:WebCsrf = [Guid]::NewGuid().ToString('N')
  $listener = New-Object Net.Sockets.TcpListener([Net.IPAddress]::Loopback, $WebPort)
  $listener.Start()
  Write-Host ('bez web: listening on http://127.0.0.1:' + $WebPort + '/')
  Initialize-BezSupport
  try {
    while ($true) {
      Invoke-BezSupportTick
      if (-not $listener.Pending()) { Start-Sleep -Milliseconds 100; continue }
      $client = $listener.AcceptTcpClient()
      try { Handle-BezClient $client } catch { Write-Host ('bez web: ' + $_.Exception.Message) } finally { $client.Close() }
    }
  } finally { Close-BezSupport; $listener.Stop() }
}
function Ensure-Web {
  if (Test-LocalPort $WebPort) { return }
  Start-Process -FilePath 'powershell.exe' -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-WindowStyle', 'Hidden', '-File', ('"' + $CliPath + '"'), 'web-serve') -WindowStyle Hidden
  for ($i = 0; $i -lt 40; $i++) {
    if (Test-LocalPort $WebPort) { return }
    Start-Sleep -Milliseconds 250
  }
  throw 'web dashboard did not start; run bez logs'
}
function Ensure-Tray {
  Ensure-Web
  $trayCmd = 'powershell.exe -NoProfile -ExecutionPolicy Bypass -STA -WindowStyle Hidden -File "' + $CliPath + '" tray-serve'
  New-ItemProperty -Path $RunKey -Name $TrayRunKeyName -Value $trayCmd -PropertyType String -Force | Out-Null
  Start-Process -FilePath 'powershell.exe' -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-STA', '-WindowStyle', 'Hidden', '-File', ('"' + $CliPath + '"'), 'tray-serve') -WindowStyle Hidden
}
function Web-Bez {
  if (-not (Test-Installed)) { Die 'run bez install first' }
  Ensure-Tray
  Start-Process ('http://127.0.0.1:' + $WebPort + '/')
  Write-Host ('bez: local dashboard opened at http://127.0.0.1:' + $WebPort + '/')
}
__BEZ_DESKTOP_SUPPORT__

if (-not $PSScriptRoot) { Install-Bez; return }
Test-Windows
$Command = 'help'
if ($args.Count -gt 0) { $Command = [string]$args[0] }
switch ($Command) {
  'install' { Install-Bez }
  'smart' { Activate-Bez 'smart' }
  'all' { Activate-Bez 'all' }
  'update' { Update-Bez }
  'upgrade' { Upgrade-Bez }
  'profile' {
    if ($args.Count -lt 2 -or $args.Count -gt 3 -or ($args.Count -eq 3 -and $args[2] -cne '--use-cached')) { Die 'profile requires smart or full' }
    try { Set-BezProfile ([string]$args[1]) -ConfirmCached:($args.Count -eq 3) }
    catch {
      if ($_.Exception.Message -ceq 'BEZ_CONFIRM_PROFILE_CACHE') { Write-Host 'BEZ_CONFIRM_PROFILE_CACHE'; exit 75 }
      throw
    }
  }
  'connection' { if ($args.Count -lt 2) { Die 'connection requires off, local, global or smart-dns' }; Set-BezConnection ([string]$args[1]) }
  'restart-ui' { Restart-BezUi }
  'version' { Write-Host $BezClientVersion }
  '--version' { Write-Host $BezClientVersion }
  'tray' { Ensure-Tray }
  'web' { Web-Bez }
  'web-serve' { Start-WebServe }
  'support-action' { if ($args.Count -ne 2) { Die 'support action required' }; Invoke-BezSupportActionCommand ([string]$args[1]) }
  'tray-serve' { Start-BezTray }
  'off' { Off-Bez }
  'status' { Status-Bez }
  'wsl' { Invoke-BezWslCli -Arguments @($args | Select-Object -Skip 1) }
  'smart-dns-setup' { $sid=if($args.Count -gt 1){[string]$args[1]}else{''}; Install-BezSmartDnsRuntime $sid }
  'smart-dns-status' { Get-BezSmartDnsState | ConvertTo-Json -Depth 10 }
  'wsl-status' { $distro = if ($args.Count -gt 1) { [string]$args[1] } else { '' }; Get-BezWslStatus $distro | ConvertTo-Json -Depth 8 }
  'logs' { Logs-Bez }
  'proxy' { Proxy-Bez }
  'unproxy' { Unproxy-Bez }
  default { Write-Host 'usage: bez install|smart|all|profile|connection|web|tray|update|upgrade|off|status|wsl|wsl-status|logs|proxy|unproxy|version' }
}
`;
  const baseUrl = publicBaseUrl.replace(/\/+$/, "").replace(/['\r\n]/g, "");
  // The token travels inside a PowerShell single-quoted string: a quote is
  // escaped by doubling it, and a line break would end the statement.
  const configToken = clientToken.replace(/'/g, "''").replace(/[\r\n]/g, "");
  const dashboardB64 = Buffer.from(DASHBOARD_HTML, "utf8").toString("base64");
  const hostsB64 = Buffer.from(JSON.stringify({domains: BEZ_HOSTS_DOMAINS, targets: getBezHostsTargets().map(({ id, label }) => ({ id, label })), begin: BEZ_HOSTS_LEGACY_WINDOWS_BEGIN, end: BEZ_HOSTS_LEGACY_WINDOWS_END}), 'utf8').toString('base64');
  return script
    .replace('__BEZ_DESKTOP_SUPPORT__', () => bezDesktopPowerShellSupport() + windowsDesktopPowerShell() + windowsSupportPowerShell() + windowsWslDiagnosticsPowerShell() + windowsWslIntegrationPowerShell() + windowsProxyNativePowerShell() + windowsSmartDnsPowerShell())
    .replace('__BEZ_VERSION__', () => BEZ_CLIENT_VERSION)
    .replace('__BEZ_PAC_B64__', () => Buffer.from(BEZ_PAC_TEMPLATE, 'utf8').toString('base64'))
    .replace('__BEZ_HOSTS_B64__', () => hostsB64)
    .replace('__BEZ_HOSTS_PROBE_URL__', () => BEZ_HOSTS_PROBE_URL)
    .replace(`$BaseUrl = '__BEZ_BASE_URL__'`, () => `$BaseUrl = '${baseUrl}'`)
    .replace(`$ConfigToken = '__BEZ_CONFIG_TOKEN__'`, () => `$ConfigToken = '${configToken}'`)
    .replace(`$DashboardHtmlB64 = '__BEZ_HTML_B64__'`, () => `$DashboardHtmlB64 = '${dashboardB64}'`) + "\n";
}
