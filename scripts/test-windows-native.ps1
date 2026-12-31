param(
 [Parameter(Mandatory=$true)][string]$PayloadDir,
 [Parameter(Mandatory=$true)][string]$InstallerPath,
 [Parameter(Mandatory=$true)][string]$ExpectedCommit,
 [Parameter(Mandatory=$true)][string]$ExpectedVersion,
 [Parameter(Mandatory=$true)][ValidateSet('windows-x64','windows-arm64')][string]$ExpectedPlatform,
 [Parameter(Mandatory=$true)][string]$ReportDir,
 [switch]$RequireTrayRegistration
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
if(-not $IsWindows){throw 'This smoke test requires real Windows'}
. (Join-Path $PSScriptRoot 'fixtures/windows-powershell51-environment.ps1')
$Utf8=[Text.UTF8Encoding]::new($false)
$Lf=[string][char]10
# The two places of the machine where the network of this smoke shows.
$hostsPath=Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
$proxyPath='Software\Microsoft\Windows\CurrentVersion\Internet Settings'
$PayloadDir=[IO.Path]::GetFullPath($PayloadDir)
$ReportDir=[IO.Path]::GetFullPath($ReportDir)
[void][IO.Directory]::CreateDirectory($ReportDir)
$script:CommandIndex=0

function Assert-True([bool]$Condition,[string]$Message) {
 if(-not $Condition){throw $Message}
}
function Write-Json([string]$Path,$Value) {
 [IO.File]::WriteAllText($Path,($Value|ConvertTo-Json -Depth 30),$Utf8)
}
function Write-SmokePhase([string]$Phase,$Details=$null) {
 # Use the host stream so diagnostics never become a function's return value.
 # Do not record command arguments, stdin, provisioning data or environment.
 try {
  $event=[ordered]@{time=[DateTime]::UtcNow.ToString('o');phase=$Phase;details=$Details}
  $line=$event|ConvertTo-Json -Depth 4 -Compress
  Write-Host ('[bez-smoke] '+$line)
  [IO.File]::AppendAllText((Join-Path $ReportDir 'progress.jsonl'),($line+$Lf),$Utf8)
 } catch {
  # A diagnostic sink must never interrupt native checks or their cleanup.
  try {Write-Warning 'Smoke phase trace unavailable; native checks and cleanup will continue.' -WarningAction Continue}catch{}
 }
}
function Invoke-Bounded(
 [string]$File,[string[]]$Arguments=@(),[string]$InputText='',
 [int]$Seconds=30,[switch]$AllowFailure
) {
 $start=[Diagnostics.ProcessStartInfo]::new()
 $start.FileName=$File
 Set-BezWindowsPowerShell51Environment $start
 $start.UseShellExecute=$false
 $start.CreateNoWindow=$true
 $start.RedirectStandardInput=$true
 $start.RedirectStandardOutput=$true
 $start.RedirectStandardError=$true
 $start.StandardOutputEncoding=$Utf8
 $start.StandardErrorEncoding=$Utf8
 foreach($argument in $Arguments){[void]$start.ArgumentList.Add($argument)}
 $process=[Diagnostics.Process]::new()
 $process.StartInfo=$start
 $traceCommand=[ordered]@{index=$script:CommandIndex+1;file=[IO.Path]::GetFileName($File);seconds=$Seconds}
 Write-SmokePhase 'command-start' $traceCommand
 try {
  Assert-True ($process.Start()) 'Native process did not start'
  Write-SmokePhase 'command-started' @{index=$traceCommand.index;pid=$process.Id}
  $stdoutTask=$process.StandardOutput.ReadToEndAsync()
  $stderrTask=$process.StandardError.ReadToEndAsync()
  if($InputText){$process.StandardInput.Write($InputText)}
  $process.StandardInput.Close()
  if(-not $process.WaitForExit($Seconds*1000)){
   Write-SmokePhase 'command-timeout' $traceCommand
   try{$process.Kill($true)}catch{}
   [void]$process.WaitForExit(5000)
   throw ('Native command exceeded its time budget: '+[IO.Path]::GetFileName($File))
  }
  Write-SmokePhase 'command-exited' @{index=$traceCommand.index;exitCode=$process.ExitCode}
  if(-not $stdoutTask.Wait(5000) -or -not $stderrTask.Wait(5000)){
   throw 'Native command left inherited output handles open'
  }
  Write-SmokePhase 'command-output-closed' $traceCommand
  $stdout=$stdoutTask.Result
  $stderr=$stderrTask.Result
  $code=$process.ExitCode
  $script:CommandIndex++
  $log=Join-Path $ReportDir ('command-{0:D3}.log' -f $script:CommandIndex)
  [IO.File]::WriteAllText($log,('executable='+[IO.Path]::GetFileName($File)+$Lf+'exitCode='+$code+$Lf+$stdout+$Lf+$stderr),$Utf8)
  if($code -ne 0 -and -not $AllowFailure){
   throw ('Native command failed: '+[IO.Path]::GetFileName($File)+' '+($Arguments -join ' ')+' (exit '+$code+'): '+$stderr.Trim())
  }
  return [pscustomobject]@{Code=$code;Stdout=$stdout;Stderr=$stderr}
 } finally {$process.Dispose()}
}
function Get-SettingsHashes([string]$Directory,[string[]]$Names) {
 $result=[ordered]@{}
 foreach($name in $Names){
  $file=Join-Path $Directory $name
  Assert-True (Test-Path -LiteralPath $file -PathType Leaf) ('Missing preserved setting: '+$name)
  $result[$name]=(Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLowerInvariant()
 }
 return $result
}
function Get-NetworkFingerprint {
 Write-SmokePhase 'network-registry-begin'
 $proxy=[ordered]@{}
 $key=Get-Item -LiteralPath 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
 foreach($name in @('ProxyEnable','ProxyServer','ProxyOverride','AutoConfigURL','AutoDetect')){
  $proxy[$name]=$key.GetValue($name,$null)
 }
 $run=Get-Item -LiteralPath 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -ErrorAction SilentlyContinue
 $startup=if($run){$run.GetValue('BezVPN',$null)}else{$null}
 Write-SmokePhase 'network-routes-begin'
 $routes=@(Get-NetRoute -ErrorAction Stop | Select-Object InterfaceIndex,AddressFamily,DestinationPrefix,NextHop,RouteMetric,Protocol | Sort-Object InterfaceIndex,AddressFamily,DestinationPrefix,NextHop,RouteMetric,Protocol)
 Write-SmokePhase 'network-routes-end'
 Write-SmokePhase 'network-dns-begin'
 $dns=@(Get-DnsClientServerAddress -ErrorAction Stop | Select-Object InterfaceIndex,AddressFamily,ServerAddresses | Sort-Object InterfaceIndex,AddressFamily)
 Write-SmokePhase 'network-dns-end'
 $json=[ordered]@{proxy=$proxy;startup=$startup;routes=$routes;dns=$dns;hosts=(Get-FileHash -LiteralPath $hostsPath -Algorithm SHA256).Hash}|ConvertTo-Json -Depth 15 -Compress
 $digest=[Security.Cryptography.SHA256]::HashData($Utf8.GetBytes($json))
 return [ordered]@{sha256=[Convert]::ToHexString($digest).ToLowerInvariant();routeCount=$routes.Count;dnsInterfaceCount=$dns.Count}
}
. (Join-Path $PSScriptRoot 'test-windows-native-transport.ps1')
. (Join-Path $PSScriptRoot 'test-windows-native-installer.ps1')
. (Join-Path $PSScriptRoot 'fixtures/windows-installer-run.ps1')

function Assert-Settings($Before,$After) {
 Assert-True (($Before|ConvertTo-Json -Compress) -ceq ($After|ConvertTo-Json -Compress)) 'Installation changed existing user settings'
}

$temporaryBase=if($env:RUNNER_TEMP){$env:RUNNER_TEMP}else{[IO.Path]::GetTempPath()}
$scratch=Join-Path $temporaryBase ('bez-native-smoke-'+[Guid]::NewGuid().ToString('N'))
$app=Join-Path (Join-Path $scratch 'local Тест data') 'BezVPN'
[void][IO.Directory]::CreateDirectory($scratch)
$environmentNames=@('BEZ_DESKTOP_STATE_DIR','BEZ_HOME','BEZ_RUNTIME_ROOT','BEZ_XRAY_CONFIG')
$previousEnvironment=@{}
foreach($name in $environmentNames){$previousEnvironment[$name]=[Environment]::GetEnvironmentVariable($name,'Process')}
$env:BEZ_DESKTOP_STATE_DIR=$app
$env:BEZ_HOME=$app
$env:BEZ_RUNTIME_ROOT=Join-Path $app 'runtime'
$env:BEZ_XRAY_CONFIG=Join-Path $app 'config.json'
$bez=Join-Path $PayloadDir 'bezvpn.exe'
$failures=[Collections.Generic.List[string]]::new()
$report=[ordered]@{
 schema='bez.windows.smoke.v1';sourceCommit=$ExpectedCommit;version=$ExpectedVersion;platform=$ExpectedPlatform
 runtimeVerified=$false;allFourExecutablesRan=$false;installerPassed=$false;settingsPreserved=$false
 tamperedPayloadRejected=$false;runtimeRecoveryPassed=$false;nativeWebPassed=$false;traySnapshotPassed=$false
 trayRegistered=$false;visibleTrayManuallyVerified=$false;updaterDisabled=$false;tailscaleSmartStatusPassed=$false
 realTransportPassed=$false;systemProxyPassed=$false;nativeCandidateRefusalPassed=$false;transport=$null;nsis=$null
 networkAndStartupUnchanged=$false;ownedProcessesStopped=$false;limitations=@();passed=$false
}
$initialNetwork=$null
$networkSnapshot=$null
try {
 $architecture=[Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString().ToLowerInvariant()
 Assert-True (($ExpectedPlatform -eq 'windows-x64' -and $architecture -eq 'x64') -or ($ExpectedPlatform -eq 'windows-arm64' -and $architecture -eq 'arm64')) 'Smoke requires the matching native Windows architecture'
 Write-SmokePhase 'smoke-start' @{platform=$ExpectedPlatform;sourceCommit=$ExpectedCommit}
 $initialNetwork=Get-NetworkFingerprint
 # What the network of this machine looks like now. The smoke gives it back
 # exactly so, also when a step fails.
 $networkSnapshot=Get-InstallerNetworkSnapshot $hostsPath $proxyPath
 $identity=(Invoke-Bounded -File $bez -Arguments @('runtime','identity','--json')).Stdout|ConvertFrom-Json
 Assert-True ($identity.sourceCommit -ceq $ExpectedCommit -and $identity.version -ceq $ExpectedVersion -and $identity.platform -ceq $ExpectedPlatform) 'Built executable identity does not match the release'
 $manifest=(Invoke-Bounded -File $bez -Arguments @('runtime','verify',$PayloadDir)).Stdout|ConvertFrom-Json
 Assert-True ($manifest.sourceCommit -ceq $ExpectedCommit -and @($manifest.artifacts.PSObject.Properties.Name).Count -eq 4) 'Runtime manifest is incomplete'
 $report.runtimeVerified=$true
 $routes=(Invoke-Bounded -File (Join-Path $PayloadDir 'bezvpn-engine.exe') -Arguments @('plan-routes') -InputText '{"schema":"bez.native-xray-policy.v1","ownerUid":501,"bypassCidrs":["198.51.100.1/32"]}').Stdout|ConvertFrom-Json
 Assert-True (@($routes).Count -gt 0) 'Native Xray helper did not execute its shared route planner'
 $health=(Invoke-Bounded -File (Join-Path $PayloadDir 'bezvpn-dns.exe') -Arguments @('validate-health') -InputText '{"mode":"off"}').Stdout|ConvertFrom-Json
 Assert-True ($health.mode -ceq 'off') 'Native DNS helper did not execute its shared settings validator'
 # The read-only NRPT adapter has its own 30s command deadline. Allow it
 # to return its bounded result/error before the outer smoke process deadline.
 $smartStatus=(Invoke-Bounded -File (Join-Path $PayloadDir 'bezvpn-dns.exe') -Arguments @('tailscale-smart-status') -Seconds 45).Stdout|ConvertFrom-Json
 Assert-True ($smartStatus.platform -ceq 'windows' -and $smartStatus.privileged -eq $false -and $smartStatus.verified -eq $true) 'Read-only Tailscale Smart status did not verify the clean host without elevation'
 Assert-True ($smartStatus.configured -eq $false -and $smartStatus.active -eq $false -and $smartStatus.capability -ceq 'configuration-required') 'A clean host must report Tailscale Smart unavailable until configured'
 $report.tailscaleSmartStatusPassed=$true

 # The package installs itself; without a desktop nothing is started.
 $setup=@('setup','--no-desktop')
 Write-SmokePhase 'installer-begin'
 $report.nsis=Invoke-NativeInstallerAcceptance -InstallerPath $InstallerPath -PayloadDir $PayloadDir -App $app -Directory (Join-Path $ReportDir 'nsis')
 Write-SmokePhase 'installer-end'
 Assert-True $report.nsis.passed 'Actual NSIS installer acceptance failed'
 # The acceptance ends with a removal: a person may install it again.
 [void](Invoke-Bounded -File $bez -Arguments $setup -Seconds 90)
 Write-Json (Join-Path $app 'native-client.json') @{schema='bez.native.client.v1';baseUrl='https://fixture.invalid';configToken='fixture-token';version=$ExpectedVersion}
 $installed=(Invoke-Bounded -File $bez -Arguments @('runtime','verify')).Stdout|ConvertFrom-Json
 Assert-True ($installed.sourceCommit -ceq $ExpectedCommit -and $installed.platform -ceq $ExpectedPlatform) 'Installed runtime is not the verified native release'
 $launcher=Join-Path $app 'bin\bezvpn.exe'
 $launched=(Invoke-Bounded -File $launcher -Arguments @('runtime','identity','--json')).Stdout|ConvertFrom-Json
 Assert-True ($launched.sourceCommit -ceq $ExpectedCommit) 'Stable Windows launcher did not resolve the installed runtime'
 $report.installerPassed=$true

 # Only the new candidate command is refused; normal Windows connection modes are unchanged.
 $beforeCandidate=Get-NetworkFingerprint
 foreach($mode in @('smart-dns','full-tun')){
  $request=Invoke-Bounded -File $launcher -Arguments @('windows-native-worker',$mode) -AllowFailure
  Assert-True ($request.Code -ne 0 -and $request.Stderr.Contains('staging-only candidate') -and $request.Stderr.Contains('network settings unchanged')) ('Installed launcher did not refuse native candidate: '+$mode)
 }
 $badCandidate=Invoke-Bounded -File $launcher -Arguments @('windows-native-worker','smart-dns','--worker','unexpected.exe') -AllowFailure
 Assert-True ($badCandidate.Code -ne 0 -and $badCandidate.Stderr.Contains('Usage:') -and $badCandidate.Stderr.Contains('network settings unchanged')) 'Installed launcher accepted a caller-supplied worker'
 Assert-Settings $beforeCandidate (Get-NetworkFingerprint)
 Assert-True (-not (Test-Path -LiteralPath (Join-Path $app 'runtime-jobs\xray-supervisor.json'))) 'Refused candidate unexpectedly started the VPN engine'
 $report.nativeCandidateRefusalPassed=$true

 $settings=[ordered]@{
  'state'=('mode=smart'+$Lf);'endpoint'=('auto-maxspeed'+$Lf);'proxy-mode'=('mode=socks'+$Lf)
  'ports'=('socks=59198'+$Lf+'http=59199'+$Lf);'auto-update'=('enabled=0'+$Lf)
  'auto-heal.json'='{"backgroundEnabled":false,"intervalSeconds":300,"speedLimitMiBPerHour":0}'
  'exit-country.json'='{"profiles":{"smart":"fi"},"ai":{"country":"auto","maxLatencyMs":2000,"minSpeedMbps":5}}'
  'site-routing.json'='{"schema":2,"siteOverrides":{},"groupOverrides":{"ci-claude":{"owned":true,"values":{"id":"ci-claude","name":"CI Claude","domains":["claude.ai"],"country":"auto","strategy":"maxspeed","selection":{"mode":"sticky","affinity":"egress-ip","allowSystem":false},"egressGuard":{"denyCountries":["JP","CN"],"denyIps":["198.51.100.0/24","2001:db8::/32"],"unknown":"block"}}}}}'
  'config.json'='{"inbounds":[],"outbounds":[{"tag":"fixture","protocol":"vless"},{"tag":"direct","protocol":"freedom"}],"routing":{"rules":[{"type":"field","domain":["full:chatgpt.com"],"outboundTag":"fixture"}]}}'
 }
 $settings['config-base.json']=$settings['config.json']
 foreach($name in $settings.Keys){[IO.File]::WriteAllText((Join-Path $app $name),$settings[$name],$Utf8)}
 $preservedNames=@($settings.Keys)+@('runtime\current.json')
 $before=Get-SettingsHashes $app $preservedNames
 [void](Invoke-Bounded -File $bez -Arguments $setup -Seconds 90)
 Assert-Settings $before (Get-SettingsHashes $app $preservedNames)
 $report.settingsPreserved=$true

 $tampered=Join-Path $scratch 'tampered-payload'
 Copy-Item -LiteralPath $PayloadDir -Destination $tampered -Recurse
 $altered=Join-Path $tampered 'bezvpn-tray.exe'
 $bytes=[IO.File]::ReadAllBytes($altered);$bytes[0]=$bytes[0] -bxor 1;[IO.File]::WriteAllBytes($altered,$bytes)
 $rejected=Invoke-Bounded -File $bez -Arguments @('runtime','verify',$tampered) -AllowFailure
 Assert-True ($rejected.Code -ne 0) 'Native verification accepted a modified executable'
 $rejected=Invoke-Bounded -File (Join-Path $tampered 'bezvpn.exe') -Arguments $setup -Seconds 90 -AllowFailure
 Assert-True ($rejected.Code -ne 0 -and ($rejected.Stderr+$rejected.Stdout) -match 'verification failed') 'A package with a changed program was installed'
 Assert-Settings $before (Get-SettingsHashes $app $preservedNames)
 $report.tamperedPayloadRejected=$true
 $recovery=(Invoke-Bounded -File $bez -Arguments @('runtime','recover')).Stdout|ConvertFrom-Json
 Assert-True ($recovery.recovered -eq $false) 'Clean runtime incorrectly reported an interrupted activation'
 $report.runtimeRecoveryPassed=$true
 [void](Invoke-Bounded -File $bez -Arguments @('auto-update','status'))
 Assert-True ([IO.File]::ReadAllText((Join-Path $app 'auto-update')) -ceq ('enabled=0'+$Lf)) 'Smoke would permit an external update check'
 $report.updaterDisabled=$true

 $session=[Diagnostics.Process]::GetCurrentProcess().SessionId
 $explorer=@(Get-Process -Name explorer -ErrorAction SilentlyContinue | Where-Object {$_.SessionId -eq $session}).Count -gt 0
 $report.interactiveExplorerPresent=$explorer
 $reservation=[Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,28110)
 try{$reservation.Start()}finally{$reservation.Stop()}
 [void](Invoke-Bounded -File $bez -Arguments @('runtime','start') -Seconds 35)
 $webJob=[IO.File]::ReadAllText((Join-Path $app 'runtime-jobs\com.bezrabotnyi.bez-web.json'))|ConvertFrom-Json
 Write-SmokePhase 'desktop-listener-begin'
 $listeners=@(Get-NetTCPConnection -LocalAddress '127.0.0.1' -LocalPort 28110 -State Listen -ErrorAction Stop)
 Write-SmokePhase 'desktop-listener-end'
 Assert-True ($listeners.Count -gt 0 -and @($listeners|Where-Object {$_.OwningProcess -ne $webJob.pid}).Count -eq 0) 'Native API listener is not owned by this isolated runtime'
 $state=Invoke-RestMethod -Uri 'http://127.0.0.1:28110/api/v1/state' -TimeoutSec 10 -NoProxy
 Assert-True ($state.runtimeEngine -ceq 'rust' -and $state.connection -ceq 'off') 'Native desktop did not remain disconnected'
 Assert-True ($state.sourceCommit -ceq $ExpectedCommit -and $state.clientVersion -ceq $ExpectedVersion) 'Native API is serving a different release'
 $report.nativeWebPassed=$true
 # A person is asked about sending the state, nothing is chosen for them, and a
 # report saved on Windows names this system without the account key or home folder.
 Assert-True ($state.support.telemetryAsked -eq $false -and $state.support.telemetryEnabled -eq $false) 'Native API answered the telemetry question for the person'
 $supportReport=Invoke-RestMethod -Uri 'http://127.0.0.1:28110/api/report' -TimeoutSec 20 -NoProxy
 Assert-True ($supportReport.text -cmatch 'windows (x64|arm64)' -and $supportReport.text.Contains($ExpectedVersion)) 'Support report does not name this system and version'
 Assert-True (-not $supportReport.text.Contains('fixture-token') -and -not $supportReport.text.Contains($env:USERPROFILE)) 'Support report reveals the account key or the home folder'
 $report.supportReportPassed=$true
 $snapshot=(Invoke-Bounded -File (Join-Path $PayloadDir 'bezvpn-tray.exe') -Arguments @('--snapshot')).Stdout|ConvertFrom-Json
 Assert-True (@($snapshot.menu).Count -gt 0) 'Native tray did not consume the shared API/menu'
 $report.traySnapshotPassed=$true
 $report.allFourExecutablesRan=$true

 $tray=$null;$deadline=[DateTime]::UtcNow.AddSeconds(15)
 do {
  $inspection=Invoke-Bounded -File (Join-Path $PayloadDir 'bezvpn-tray.exe') -Arguments @('--inspect') -Seconds 5 -AllowFailure
  if($inspection.Code -eq 0){$tray=$inspection.Stdout|ConvertFrom-Json;break}
  Start-Sleep -Milliseconds 500
 } while([DateTime]::UtcNow -lt $deadline)
 if($tray){
  Assert-True ($tray.renderer -ceq 'rust-win32' -and $tray.nativeIconRegistered -eq $true -and $tray.apiConnected -eq $true) 'Windows tray receipt did not confirm a registered native icon and shared API'
  Assert-True ($null -eq $tray.buttonWindowVisible -and $tray.visibility -ceq 'notification-area-or-overflow') 'Windows tray receipt invented a visible AppKit button'
  $report.trayRegistered=$true
 } else {
  $report.limitations+= 'No fresh native tray registration receipt; this runner session cannot establish a working notification icon.'
  if($RequireTrayRegistration -or $explorer){throw 'Native Windows tray registration was not demonstrated'}
 }
 $report.limitations+= 'The actual visible notification area is not manually inspected by this automation.'
 Assert-True (-not (Test-Path -LiteralPath (Join-Path $app 'runtime-jobs\xray-supervisor.json'))) 'Desktop-only smoke unexpectedly started the VPN engine'
 Assert-True (-not (Test-Path -LiteralPath (Join-Path $app 'auto-update-request'))) 'Desktop-only smoke queued an external update'
 Write-SmokePhase 'transport-begin'
 $report.transport=Invoke-NativeTransportAcceptance -Bez $bez -App $app -Directory (Join-Path $ReportDir 'transport')
 Write-SmokePhase 'transport-end'
 $report.realTransportPassed=$report.transport.localHttpsPassed -and $report.transport.httpConnectPassed
 $report.systemProxyPassed=$report.transport.systemProxyConsumerPassed -and $report.transport.proxyRestored -and $report.transport.deadExitRestoredNetwork
 Assert-Settings $before (Get-SettingsHashes $app $preservedNames)
} catch {$failures.Add($_.Exception.Message)} finally {
 Write-SmokePhase 'cleanup-begin'
 $left=@()
 $clientsStopped=$false
 try {
  if(Test-Path -LiteralPath (Join-Path $app 'runtime')){
   [void](Invoke-Bounded -File $bez -Arguments @('runtime','stop') -Seconds 20)
   foreach($job in @(Get-ChildItem -LiteralPath (Join-Path $app 'runtime-jobs') -Filter '*.json' -ErrorAction SilentlyContinue)){
    $record=[IO.File]::ReadAllText($job.FullName)|ConvertFrom-Json
    $running=Get-Process -Id $record.pid -ErrorAction SilentlyContinue
    if($running -and $running.Path -and [IO.Path]::GetFullPath($running.Path) -ieq [IO.Path]::GetFullPath($record.executable)){$left+=$record.pid}
   }
  }
 } catch {$failures.Add('Managed runtime cleanup: '+$_.Exception.Message)}
 # A program of the client that the managed stop did not reach is stopped by
 # its own identity, and its exit is confirmed.
 try {
  $ownedProcesses=@(Get-InstallerOwnedProcesses $app)
  $survivors=@(Stop-InstallerOwnedProcesses $app $ownedProcesses {param($processId) Stop-Process -Id $processId -Force -ErrorAction SilentlyContinue} { @(Get-InstallerOwnedProcesses $app|ForEach-Object {$_.pid}) } {param($owned) Test-InstallerOwnedProcessIdentity -Owned $owned})
  if($left.Count){$failures.Add('Owned desktop processes survived runtime stop: '+($left -join ', '))}
  Assert-True ($survivors.Count -eq 0) ('Owned desktop processes survived the cleanup: '+($survivors -join '; '))
  $report.ownedProcessSurvivors=$survivors
  $report.ownedProcessesStopped=$true
  # The network is only given back once no program of the client is alive any
  # more, so a leftover can never wake up on a machine without its isolation.
  $clientsStopped=$true
 } catch {$failures.Add('Cleanup: '+$_.Exception.Message)}
 try {
  # The network of this machine is given back exactly as it was, also when a
  # step of the smoke failed, but only while no client is running any more.
  if($networkSnapshot){Restore-InstallerNetworkSnapshot $networkSnapshot $hostsPath {param($saved) Restore-InstallerRegistryValue $saved} $clientsStopped}
 } catch {$failures.Add('Network restore: '+$_.Exception.Message)}
 try {
  if($initialNetwork){
   $after=Get-NetworkFingerprint
   Assert-True ($initialNetwork.sha256 -ceq $after.sha256) 'Smoke changed proxy, startup, DNS, routes or hosts'
   $report.networkAndStartupUnchanged=$true
   $report.networkFingerprint=$after
  }
 } catch {$failures.Add('Network invariant: '+$_.Exception.Message)}
 foreach($name in $environmentNames){[Environment]::SetEnvironmentVariable($name,$previousEnvironment[$name],'Process')}
 $report.passed=$failures.Count -eq 0
 $report.errors=$failures.ToArray()
 Write-Json (Join-Path $ReportDir 'smoke-result.json') $report
 try {Remove-Item -LiteralPath $scratch -Recurse -Force -ErrorAction Stop}catch{
  $report.limitations+= 'Isolated temporary smoke files could not all be removed.'
  Write-Json (Join-Path $ReportDir 'smoke-result.json') $report
 }
}
Write-SmokePhase 'smoke-finished' @{passed=$report.passed}
$report|ConvertTo-Json -Depth 15
if($failures.Count){throw ($failures -join '; ')}
