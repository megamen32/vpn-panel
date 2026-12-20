param(
 [Parameter(Mandatory=$true)][string]$PayloadDir,
 [Parameter(Mandatory=$true)][string]$BaselineRuntime,
 [Parameter(Mandatory=$true)][string]$ExpectedCommit,
 [Parameter(Mandatory=$true)][string]$ReportDir,
 [switch]$VerifyLegacyMigrationFallback
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
if(-not $IsWindows){throw 'Native updater acceptance requires Windows'}
if($env:GITHUB_ACTIONS -cne 'true' -or $env:RUNNER_ENVIRONMENT -cne 'github-hosted'){throw 'Native updater temporary trust requires a disposable GitHub-hosted runner'}
$principal=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if(-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Native updater temporary trust requires the hosted runner administrator context'}
$Utf8=[Text.UTF8Encoding]::new($false)
$PayloadDir=[IO.Path]::GetFullPath($PayloadDir)
$BaselineRuntime=[IO.Path]::GetFullPath($BaselineRuntime)
$ReportDir=[IO.Path]::GetFullPath($ReportDir)
[void][IO.Directory]::CreateDirectory($ReportDir)
$scratch=Join-Path ([IO.Path]::GetTempPath()) ('bez-native-update-'+[Guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($scratch)
$app=Join-Path $scratch 'installed Тест client'
$names=@('BEZ_DESKTOP_STATE_DIR','BEZ_HOME','BEZ_RUNTIME_ROOT','BEZ_XRAY_CONFIG','NO_PROXY')
$prior=@{}
foreach($name in $names){$prior[$name]=[Environment]::GetEnvironmentVariable($name,'Process')}
$env:BEZ_DESKTOP_STATE_DIR=$app
$env:BEZ_HOME=$app
$env:BEZ_RUNTIME_ROOT=Join-Path $app 'runtime'
$env:BEZ_XRAY_CONFIG=Join-Path $app 'config.json'
$env:NO_PROXY='127.0.0.1,localhost'
$script:Command=0
$failures=[Collections.Generic.List[string]]::new()
$report=[ordered]@{
 schema='bez.windows.updater.acceptance.v1';sourceCommit=$ExpectedCommit
 baselineSourceCommit=$null;httpsAuthenticated=$false;baselineInstalled=$false
 modifiedDownloadRejected=$false;automaticUpgradePassed=$false;settingsPreserved=$false
 currentConsumersVerified=$false;interruptedJournalRecoveryPassed=$false
 temporaryTrustStore='LocalMachine\Root';temporaryTrustThumbprint=$null;temporaryTrustVerified=$false
 temporaryTrustRemoved=$false;ownedProcessesStopped=$false;passed=$false
}
$fixture=$null;$fixtureOut=$null;$fixtureError=$null;$certificate=$null;$key=$null;$store=$null;$trustAddAttempted=$false
$bez=Join-Path $PayloadDir 'bez.exe'
function Assert-True([bool]$Value,[string]$Message){if(-not $Value){throw $Message}}
function Write-Json([string]$File,$Value){[IO.File]::WriteAllText($File,($Value|ConvertTo-Json -Depth 30),$Utf8)}
function Write-UpdatePhase([string]$Phase){
 # Diagnostics must not emit pipeline values or interrupt the native test and cleanup.
 try{
  $line=[ordered]@{time=[DateTime]::UtcNow.ToString('o');phase=$Phase}|ConvertTo-Json -Compress
  Write-Host ('[bez-update] '+$line)
  [IO.File]::AppendAllText((Join-Path $ReportDir 'progress.jsonl'),($line+[Environment]::NewLine),$Utf8)
 }catch{
  try{Write-Warning 'Update phase trace unavailable; native checks and cleanup will continue.' -WarningAction Continue}catch{}
 }
}
function Invoke-Native([string]$File,[string[]]$Arguments,[int]$Seconds=45,[switch]$AllowFailure){
 $info=[Diagnostics.ProcessStartInfo]::new()
 $info.FileName=$File;$info.UseShellExecute=$false;$info.CreateNoWindow=$true
 # As in the packaged installer and smoke repair, let Windows PowerShell use its own module defaults.
 if([IO.Path]::GetFileName($File) -ieq 'powershell.exe'){[void]$info.Environment.Remove('PSModulePath')}
 $info.RedirectStandardOutput=$true;$info.RedirectStandardError=$true
 $info.StandardOutputEncoding=$Utf8;$info.StandardErrorEncoding=$Utf8
 foreach($argument in $Arguments){[void]$info.ArgumentList.Add($argument)}
 $process=[Diagnostics.Process]::new();$process.StartInfo=$info
 try{
  Assert-True ($process.Start()) 'Native updater process failed to start'
  $out=$process.StandardOutput.ReadToEndAsync();$err=$process.StandardError.ReadToEndAsync()
  if(-not $process.WaitForExit($Seconds*1000)){try{$process.Kill($true)}catch{};throw 'Native updater command timed out'}
  if(-not $out.Wait(5000) -or -not $err.Wait(5000)){throw 'Native updater child leaked output handles'}
  $result=[pscustomobject]@{Code=$process.ExitCode;Stdout=$out.Result;Stderr=$err.Result}
  $script:Command++
  Write-Json (Join-Path $ReportDir ('command-{0:D3}.json' -f $script:Command)) $result
  if($result.Code -ne 0 -and -not $AllowFailure){throw ('Native updater command failed: '+[IO.Path]::GetFileName($File)+' '+($Arguments -join ' ')+'; '+$result.Stderr)}
  return $result
 }finally{$process.Dispose()}
}
function Settings-Hash {
 $hashes=[ordered]@{}
 foreach($name in @('state','endpoint','proxy-mode','ports','auto-update','auto-heal.json','site-routing.json','config.json','config-base.json','native-client.json')){
  $hashes[$name]=(Get-FileHash -LiteralPath (Join-Path $app $name) -Algorithm SHA256).Hash
 }
 return ($hashes|ConvertTo-Json -Compress)
}
function Read-Current {
 return ((Invoke-Native -File $bez -Arguments @('runtime','verify')).Stdout|ConvertFrom-Json)
}
. (Join-Path $PSScriptRoot "fixtures/windows-native-legacy-migration.ps1")
function Read-ExactMigrationJob([string]$Label,[string]$Target,[string]$Name) {
 $path=Join-Path $app ('runtime-jobs/'+$Label+'.json')
 $info=Get-Item -LiteralPath $path -ErrorAction Stop
 Assert-True ($info.Length -le 8192 -and -not ($info.Attributes -band [IO.FileAttributes]::ReparsePoint)) 'Unsafe migration job receipt'
 $job=[IO.File]::ReadAllText($path)|ConvertFrom-Json
 Assert-True ($job.schema -ceq 'bez.windows.process.v1' -and $job.pid -gt 0) 'Invalid migration job record'
 $process=Get-Process -Id $job.pid -ErrorAction Stop
 $expected=[IO.Path]::GetFullPath((Join-Path (Join-Path $env:BEZ_RUNTIME_ROOT $Target) $Name))
 $recorded=[IO.Path]::GetFullPath(([string]$job.executable -replace '^\\\\\?\\',''))
 $live=[IO.Path]::GetFullPath(([string]$process.Path -replace '^\\\\\?\\',''))
 Assert-True ([StringComparer]::OrdinalIgnoreCase.Equals($recorded,$expected) -and
   [StringComparer]::OrdinalIgnoreCase.Equals($live,$expected) -and
   [uint64]$process.StartTime.ToUniversalTime().ToFileTimeUtc() -eq [uint64]$job.created) 'Migration job identity is not exact'
 return [pscustomobject]@{pid=$job.pid;created=[string]$job.created}
}
function Confirm-ReadOnlyMigrationStatus($Prior,$CandidatePointer) {
 $path=Join-Path $env:BEZ_RUNTIME_ROOT 'current.json'
 $role=Join-Path $app 'runtime-jobs/com.bezrabotnyi.bez-auto-update.json'
 $installedUpdaterExe=Join-Path (Join-Path $env:BEZ_RUNTIME_ROOT $CandidatePointer.target) 'bez.exe'
 $identity=(Invoke-Native -File $installedUpdaterExe -Arguments @('runtime','identity','--json')).Stdout|ConvertFrom-Json
 Assert-True ($identity.sourceCommit -ceq $ExpectedCommit -and $identity.version -ceq $latest.version -and $identity.platform -ceq $latest.platform) 'Installed migration CLI identity differs from candidate'
 Assert-True ((Get-FileHash -LiteralPath $installedUpdaterExe -Algorithm SHA256).Hash -ieq $latest.artifacts.bez.sha256) 'Installed migration CLI bytes differ from candidate'
 $before=@((Get-FileHash -LiteralPath $path).Hash,(Get-FileHash -LiteralPath $role).Hash,(Settings-Hash)) -join '|'
 $status=(Invoke-Native -File $installedUpdaterExe -Arguments @('auto-update','migration-status')).Stdout|ConvertFrom-Json
 $after=@((Get-FileHash -LiteralPath $path).Hash,(Get-FileHash -LiteralPath $role).Hash,(Settings-Hash)) -join '|'
 $live=Read-ExactMigrationJob 'com.bezrabotnyi.bez-auto-update' $beforePointer.target 'bez.exe'
 Assert-True ($before -ceq $after -and $live.pid -eq $Prior.pid -and $live.created -ceq $Prior.created -and
   -not (Test-Path -LiteralPath (Join-Path $app 'auto-update-request'))) 'Migration status changed owned process, pointer, request, or settings'
 return $status
}
function Invoke-OwnedLegacyMigrationFallback {
 $watcher='com.bezrabotnyi.bez-auto-update'
 $web='com.bezrabotnyi.bez-web';$tray='com.bezrabotnyi.bez-tray'
 Assert-True ((Read-Current).sourceCommit -ceq $ExpectedCommit) 'Fallback requires the previously recovered current pointer'
 Assert-True (-not (Test-Path -LiteralPath (Join-Path $app 'auto-update-request'))) 'Fallback cannot interrupt a pending update'
 $update=(Invoke-Native -File $bez -Arguments @('auto-update','status')).Stdout|ConvertFrom-Json
 Assert-True ($update.workerPid -eq $null -and $update.autoUpdateEnabled -eq $false) 'Fallback fixture requires an idle updater'
 $prior=Read-ExactMigrationJob $watcher $beforePointer.target 'bez.exe'
 $status=Confirm-ReadOnlyMigrationStatus $prior $accepted
 $priorJobs=@($prior,(Read-ExactMigrationJob $web $accepted.target 'bez.exe'),
    (Read-ExactMigrationJob $tray $accepted.target 'bez-tray.exe'))
 $effects=@{
  Stop={ [void](Invoke-Native -File $bez -Arguments @('runtime','stop') -Seconds 30) }
  VerifyStopped={
   foreach($job in $priorJobs){
    $live=Get-Process -Id $job.pid -ErrorAction SilentlyContinue
    Assert-True ($null -eq $live -or [string]$live.StartTime.ToUniversalTime().ToFileTimeUtc() -cne $job.created) 'A previous owned job survived operator stop'
   }
  }
  Start={ [void](Invoke-Native -File $bez -Arguments @('runtime','start') -Seconds 35); Verify-Consumers }
  ReadFresh={
   $current=Read-ExactMigrationJob $watcher $accepted.target 'bez.exe'
   Assert-True ((Read-Current).sourceCommit -ceq $ExpectedCommit) 'Operator start changed current pointer'
   return $current
  }
  VerifyNextRequest={
   $oldCount=@(Get-Content -LiteralPath $audit).Count
   [void](Invoke-Native -File $bez -Arguments @('auto-update','now'))
   $deadline=[DateTime]::UtcNow.AddSeconds(15)
   do{
    $next=(Invoke-Native -File $bez -Arguments @('auto-update','status')).Stdout|ConvertFrom-Json
    if($next.state -ceq 'checked' -and -not (Test-Path -LiteralPath (Join-Path $app 'auto-update-request'))){break}
    if([DateTime]::UtcNow -gt $deadline){throw 'Fresh watcher did not complete its next request'}
    Start-Sleep -Milliseconds 250
   }while($true)
   $requests=@(Get-Content -LiteralPath $audit | Select-Object -Skip $oldCount | ForEach-Object {$_|ConvertFrom-Json})
   return ($requests.Count -gt 0 -and @($requests|Where-Object {-not $_.authenticated}).Count -eq 0 -and
     $next.sourceCommit -ceq $ExpectedCommit -and $next.latestSourceCommit -ceq $ExpectedCommit -and
     -not $next.updateAvailable -and (Read-Current).sourceCommit -ceq $ExpectedCommit -and
     (Settings-Hash) -ceq $preserved)
  }
 }
 Invoke-LegacyUpdaterConsentFixture $VerifyLegacyMigrationFallback.IsPresent $status $prior $effects
}
. (Join-Path $PSScriptRoot 'fixtures/windows-native-baseline-launch.ps1')
function Verify-Consumers {
 $state=Invoke-RestMethod -Uri 'http://127.0.0.1:28110/api/v1/state' -TimeoutSec 10 -NoProxy
 Assert-True ($state.sourceCommit -ceq $ExpectedCommit -and $state.runtimeEngine -ceq 'rust' -and $state.connection -ceq 'off') 'Upgraded Web API did not consume the actual candidate'
 $tray=(Invoke-Native -File (Join-Path $PayloadDir 'bez-tray.exe') -Arguments @('--inspect')).Stdout|ConvertFrom-Json
 Assert-True ($tray.renderer -ceq 'rust-win32' -and $tray.nativeIconRegistered -eq $true -and $tray.apiConnected -eq $true) 'Upgraded native tray did not reconnect'
 foreach($label in @('com.bezrabotnyi.bez-web','com.bezrabotnyi.bez-tray')){
  $job=Get-Content -LiteralPath (Join-Path $app ('runtime-jobs/'+$label+'.json')) -Raw|ConvertFrom-Json
  Assert-True ($job.executable -match [regex]::Escape($ExpectedCommit)) 'An owned consumer still runs the baseline'
 }
}
. (Join-Path $PSScriptRoot 'fixtures/windows-native-baseline-launch.ps1')
$restartCandidate=$false
try{
 $latest=Get-Content -LiteralPath (Join-Path $PayloadDir 'runtime-manifest.json') -Raw|ConvertFrom-Json
 $baseline=Get-Content -LiteralPath (Join-Path $BaselineRuntime 'runtime-manifest.json') -Raw|ConvertFrom-Json
 Assert-True ($latest.sourceCommit -ceq $ExpectedCommit -and $baseline.sourceCommit -cne $ExpectedCommit -and $baseline.platform -ceq $latest.platform) 'Upgrade requires two different authentic same-platform builds'
 $report.baselineSourceCommit=$baseline.sourceCommit
 $report.version=$latest.version;$report.platform=$latest.platform
 [void](Invoke-Native -File $bez -Arguments @('runtime','verify',$BaselineRuntime))
 $baselineBez=Join-Path $BaselineRuntime 'bez.exe'
 $identity=(Invoke-Native -File $baselineBez -Arguments @('runtime','identity','--json')).Stdout|ConvertFrom-Json
 Assert-True ($identity.sourceCommit -ceq $baseline.sourceCommit) 'Baseline executable has a fabricated manifest identity'

 # Only the guarded disposable admin runner trusts this fresh certificate; cleanup verifies its exact bytes.
 $key=[Security.Cryptography.RSA]::Create(2048)
 $request=[Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=Bez isolated updater fixture',$key,[Security.Cryptography.HashAlgorithmName]::SHA256,[Security.Cryptography.RSASignaturePadding]::Pkcs1)
 $san=[Security.Cryptography.X509Certificates.SubjectAlternativeNameBuilder]::new()
 $san.AddIpAddress([Net.IPAddress]::Loopback);$san.AddDnsName('localhost')
 $request.CertificateExtensions.Add($san.Build())
 $request.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($true,$false,0,$true))
 $request.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509KeyUsageExtension]::new(([Security.Cryptography.X509Certificates.X509KeyUsageFlags]::DigitalSignature -bor [Security.Cryptography.X509Certificates.X509KeyUsageFlags]::KeyCertSign),$true))
 $certificate=$request.CreateSelfSigned([DateTimeOffset]::UtcNow.AddMinutes(-5),[DateTimeOffset]::UtcNow.AddHours(1))
 $store=[Security.Cryptography.X509Certificates.X509Store]::new('Root','LocalMachine')
 Write-UpdatePhase 'updater-trust-open-begin'
 $store.Open([Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
 Write-UpdatePhase 'updater-trust-open-end'
 Assert-True ($store.Certificates.Find([Security.Cryptography.X509Certificates.X509FindType]::FindByThumbprint,$certificate.Thumbprint,$false).Count -eq 0) 'Fresh updater certificate is already trusted; refusing to claim ownership'
 $trustAddAttempted=$true
 Write-UpdatePhase 'updater-trust-add-begin'
 $store.Add($certificate)
 Write-UpdatePhase 'updater-trust-add-end'
 $trusted=@($store.Certificates.Find([Security.Cryptography.X509Certificates.X509FindType]::FindByThumbprint,$certificate.Thumbprint,$false))
 Assert-True ($trusted.Count -eq 1 -and $trusted[0].GetRawCertDataString() -ceq $certificate.GetRawCertDataString()) 'Updater trust readback differs from the fresh certificate'
 $report.temporaryTrustVerified=$true;$report.temporaryTrustThumbprint=$certificate.Thumbprint
 $password=[Guid]::NewGuid().ToString('N')
 $pfx=Join-Path $scratch 'fixture.pfx'
 [IO.File]::WriteAllBytes($pfx,$certificate.Export([Security.Cryptography.X509Certificates.X509ContentType]::Pfx,$password))
 $mode=Join-Path $scratch 'mode';[IO.File]::WriteAllText($mode,'corrupt',$Utf8)
 $ready=Join-Path $scratch 'ready.json';$audit=Join-Path $ReportDir 'https-requests.jsonl'
 $config=Join-Path $scratch 'fixture.json'
 Write-Json $config @{runtime=$PayloadDir;pfx=$pfx;password=$password;token='DEMO-abcdefghijklmnopqrstuvwxyzABCDEFGHIJKL';mode=$mode;ready=$ready;audit=$audit}
 $info=[Diagnostics.ProcessStartInfo]::new()
 $info.FileName=(Get-Command node.exe).Source;$info.UseShellExecute=$false;$info.CreateNoWindow=$true
 $info.RedirectStandardOutput=$true;$info.RedirectStandardError=$true
 [void]$info.ArgumentList.Add((Join-Path $PSScriptRoot 'fixtures/windows-native-update-server.mjs'))
 [void]$info.ArgumentList.Add($config)
 $fixture=[Diagnostics.Process]::new();$fixture.StartInfo=$info
 Assert-True ($fixture.Start()) 'HTTPS update fixture did not start'
 $fixtureOut=$fixture.StandardOutput.ReadToEndAsync();$fixtureError=$fixture.StandardError.ReadToEndAsync()
 $until=[DateTime]::UtcNow.AddSeconds(15)
 while(-not [IO.File]::Exists($ready)){
  if($fixture.HasExited){
   if(-not $fixtureError.Wait(5000)){throw 'HTTPS fixture exited but stderr did not close within five seconds'}
   throw ('HTTPS fixture exited: '+$fixtureError.Result)
  }
  if([DateTime]::UtcNow -gt $until){throw 'HTTPS fixture did not become ready'}
  Start-Sleep -Milliseconds 100
 }
 $origin=(Get-Content -LiteralPath $ready -Raw|ConvertFrom-Json).url
 $provision=Join-Path $scratch 'provision.json'
 Write-Json $provision @{schema='bez.native.provision.v1';baseUrl=$origin;configToken='DEMO-abcdefghijklmnopqrstuvwxyzABCDEFGHIJKL';version=$latest.version}
 $oldPayload=Join-Path $scratch 'baseline-payload'
 Copy-Item -LiteralPath $PayloadDir -Destination $oldPayload -Recurse
 foreach($name in @('bez.exe','bez-tray.exe','bez-native-xray.exe','bez-native-dns.exe','runtime-manifest.json')){
  Copy-Item -LiteralPath (Join-Path $BaselineRuntime $name) -Destination (Join-Path $oldPayload $name) -Force
 }
 $powershell=Join-Path $env:SystemRoot 'System32/WindowsPowerShell/v1.0/powershell.exe'
 [void](Invoke-Native -File $powershell -Arguments @('-NoLogo','-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',(Join-Path $PSScriptRoot 'desktop/bez-native-install.ps1'),'-PayloadDir',$oldPayload,'-ProvisionPath',$provision,'-ExpectedCommit',$baseline.sourceCommit,'-ExpectedVersion',$baseline.version,'-ExpectedPlatform',$baseline.platform,'-AppDir',$app,'-NoDesktop','-SkipConfigurationDownload') -Seconds 90)
 Assert-True ((Read-Current).sourceCommit -ceq $baseline.sourceCommit) 'Baseline was not actually installed'
 $beforePointer=Get-Content -LiteralPath (Join-Path $env:BEZ_RUNTIME_ROOT 'current.json') -Raw|ConvertFrom-Json
 $settings=[ordered]@{
  'state'="mode=smart`n";'endpoint'="auto-maxspeed`n";'proxy-mode'="mode=socks`n";'ports'="socks=59198`nhttp=59199`n";'auto-update'="enabled=0`n"
  'auto-heal.json'='{"backgroundEnabled":false,"intervalSeconds":300,"speedLimitMiBPerHour":0}'
  'site-routing.json'='{"schema":2,"siteOverrides":{},"groupOverrides":{"fixture":{"owned":true,"values":{"id":"fixture","name":"Preserved fixture","domains":["example.invalid"],"country":"auto","egressGuard":{"denyCountries":["CN"],"denyIps":["198.51.100.0/24"],"unknown":"block"}}}}}'
  'config.json'='{"inbounds":[],"outbounds":[{"tag":"fixture","protocol":"vless"},{"tag":"direct","protocol":"freedom"}],"routing":{"rules":[{"type":"field","domain":["full:example.invalid"],"outboundTag":"fixture"}]}}'
 }
 $settings['config-base.json']=$settings['config.json']
 foreach($name in $settings.Keys){[IO.File]::WriteAllText((Join-Path $app $name),$settings[$name],$Utf8)}
 $preserved=Settings-Hash
 # The authentic old binary predates the pipe fix. Its normal desktop start
 # uses disk standard handles; all candidate capture/installer gates stay strict.
 $baselineLaunch=Start-OldBaselineDesktop -Executable $baselineBez -Manifest (Join-Path $BaselineRuntime 'runtime-manifest.json') -App $app -Directory $ReportDir
 $report.baselineExecutableSha256=$baselineLaunch.executableSha256
 $report.baselineManifestSha256=$baselineLaunch.manifestSha256
 Assert-True ((Read-Current).sourceCommit -ceq $baseline.sourceCommit) 'Baseline start changed the authentic installed runtime'
 $state=$null;$baselineTray=$null;$baselineReadyUntil=[DateTime]::UtcNow.AddSeconds(5)
 do{
  try{$state=Invoke-RestMethod -Uri 'http://127.0.0.1:28110/api/v1/state' -TimeoutSec 2 -NoProxy}catch{$state=$null}
  if($state){
   Assert-True ($state.sourceCommit -ceq $baseline.sourceCommit -and $state.clientVersion -ceq $baseline.version -and $state.runtimeEngine -ceq 'rust' -and $state.connection -ceq 'off') 'Baseline Web API served another release or enabled the connection'
   $inspection=Invoke-Native -File (Join-Path $BaselineRuntime 'bez-tray.exe') -Arguments @('--inspect') -Seconds 2 -AllowFailure
   if($inspection.Code -eq 0){$baselineTray=$inspection.Stdout|ConvertFrom-Json}
   if($baselineTray -and $baselineTray.nativeIconRegistered -eq $true -and $baselineTray.apiConnected -eq $true){break}
  }
  if([DateTime]::UtcNow -gt $baselineReadyUntil){throw 'Authentic baseline consumers did not become ready'}
  Start-Sleep -Milliseconds 100
 }while($true)
 Assert-True ($baselineTray.renderer -ceq 'rust-win32' -and $baselineTray.nativeIconRegistered -eq $true -and $baselineTray.apiConnected -eq $true) 'Baseline native tray was not registered and consuming its API'
 foreach($label in @('com.bezrabotnyi.bez-web','com.bezrabotnyi.bez-tray')){
  $job=Get-Content -LiteralPath (Join-Path $app ('runtime-jobs/'+$label+'.json')) -Raw|ConvertFrom-Json
  $name=if($label -ceq 'com.bezrabotnyi.bez-web'){'bez.exe'}else{'bez-tray.exe'}
  $expectedPath=[IO.Path]::GetFullPath((Join-Path (Join-Path $env:BEZ_RUNTIME_ROOT $beforePointer.target) $name))
  $actualPath=[IO.Path]::GetFullPath(([string]$job.executable -replace '^\\\\\?\\',''))
  $process=Get-Process -Id $job.pid -ErrorAction Stop
  $livePath=[IO.Path]::GetFullPath(([string]$process.Path -replace '^\\\\\?\\',''))
  Assert-True ([StringComparer]::OrdinalIgnoreCase.Equals($actualPath,$expectedPath) -and [StringComparer]::OrdinalIgnoreCase.Equals($livePath,$expectedPath)) 'Baseline consumer is not the exact installed executable'
 }
 $report.baselineInstalled=$true
 [void](Invoke-Native -File $baselineBez -Arguments @('auto-update','check'))
 $available=(Invoke-Native -File $baselineBez -Arguments @('auto-update','status')).Stdout|ConvertFrom-Json
 Assert-True ($available.updateAvailable -eq $true -and $available.latestSourceCommit -ceq $ExpectedCommit) 'Updater did not discover the authentic newer source'
 $rejected=Invoke-Native -File $baselineBez -Arguments @('upgrade') -Seconds 90 -AllowFailure
 Assert-True ($rejected.Code -ne 0 -and ($rejected.Stderr+$rejected.Stdout) -match 'verification failed') 'Modified HTTPS artifact was not rejected by the native updater'
 Assert-True ((Read-Current).sourceCommit -ceq $baseline.sourceCommit) 'Rejected update changed the runtime pointer'
 Assert-True ((Settings-Hash) -ceq $preserved) 'Rejected update changed settings'
 $report.modifiedDownloadRejected=$true

 [IO.File]::WriteAllText($mode,'valid',$Utf8)
 [void](Invoke-Native -File $baselineBez -Arguments @('auto-update','now'))
 $until=[DateTime]::UtcNow.AddSeconds(120)
 do{
  Start-Sleep -Milliseconds 500
  $current=Read-Current
  $status=(Invoke-Native -File $bez -Arguments @('auto-update','status')).Stdout|ConvertFrom-Json
  if($current.sourceCommit -ceq $ExpectedCommit -and $status.state -ceq 'updated' -and -not (Test-Path -LiteralPath (Join-Path $app 'auto-update-request'))){break}
  if([DateTime]::UtcNow -gt $until){throw ('Scheduled updater did not finish: '+($status|ConvertTo-Json -Compress))}
 }while($true)
 Assert-True ($status.sourceCommit -ceq $ExpectedCommit -and $status.latestSourceCommit -ceq $ExpectedCommit -and $status.updateAvailable -eq $false) 'Successful update left stale current/latest status'
 $report.automaticUpgradePassed=$true
 Verify-Consumers
 $report.currentConsumersVerified=$true
 Assert-True ((Settings-Hash) -ceq $preserved) 'Native auto-update changed existing settings'
 $report.settingsPreserved=$true
 $requests=@(Get-Content -LiteralPath $audit|ForEach-Object {$_|ConvertFrom-Json})
 Assert-True (@($requests|Where-Object {-not $_.authenticated}).Count -eq 0) 'Native update requests did not carry scoped authentication'
 foreach($name in @('bez','bez-tray','bez-native-xray','bez-native-dns')){
  Assert-True (@($requests|Where-Object {$_.mode -ceq 'valid' -and $_.status -eq 200 -and $_.path.EndsWith('/'+$name)}).Count -gt 0) ('Auto-update did not download '+$name)
 }
 $report.httpsAuthenticated=$true

 if($baseline.sourceCommit -ceq '5d353c70a61a2081e93dd500e53ef3140b95138c' -and -not $VerifyLegacyMigrationFallback){
  # This legacy release cannot automatically hand off updater ownership after interruption.
  $report.interruptionCoverage='unsupported-pinned-legacy'
 }else{
  # Simulate a crash after a real candidate pointer switch, then exercise the
  # normal recovery command. Both release identities and executables are genuine.
  $accepted=Get-Content -LiteralPath (Join-Path $env:BEZ_RUNTIME_ROOT 'current.json') -Raw|ConvertFrom-Json
  Write-Json (Join-Path $env:BEZ_RUNTIME_ROOT 'update-journal.json') @{phase='activating';next=$beforePointer.target;previous=$accepted.target}
  Write-Json (Join-Path $env:BEZ_RUNTIME_ROOT 'current.json') $beforePointer
  $recovery=(Invoke-Native -File $bez -Arguments @('runtime','recover') -Seconds 60).Stdout|ConvertFrom-Json
  Assert-True ($recovery.recovered -eq $true -and (Read-Current).sourceCommit -ceq $ExpectedCommit) 'Interrupted activation recovery did not restore the accepted pointer'
  $restartCandidate=$true
  [void](Invoke-Native -File $bez -Arguments @('runtime','start'))
  Verify-Consumers
  Assert-True ((Settings-Hash) -ceq $preserved) 'Journal recovery changed settings'
  $report.interruptedJournalRecoveryPassed=$true
 }
}catch{
 $failures.Add($_.Exception.Message)
 if($VerifyLegacyMigrationFallback -and $restartCandidate -and $_.Exception.Message -cmatch 'managed job still runs another release|managed-job release mismatch: updater'){
  try {
   $receipt=Invoke-OwnedLegacyMigrationFallback
   $receipt | Add-Member -NotePropertyName packagedCandidateReadOnlyVerified -NotePropertyValue $true
   Write-Json (Join-Path $ReportDir 'legacy-fallback-result.json') $receipt
  } catch { $failures.Add('Separate legacy migration fallback was not verified') }
 }
}finally{
 try{
  if(Test-Path -LiteralPath (Join-Path $app 'runtime')){[void](Invoke-Native -File $bez -Arguments @('runtime','stop') -Seconds 30)}
  $live=@(Get-CimInstance Win32_Process|Where-Object {$_.ExecutablePath -and $_.ExecutablePath.StartsWith($app,[StringComparison]::OrdinalIgnoreCase)})
  Assert-True ($live.Count -eq 0) 'Owned update-test processes survived cleanup'
  $report.ownedProcessesStopped=$true
 }catch{$failures.Add('Cleanup: '+$_.Exception.Message)}
 try{
  if($fixture){
   if(-not $fixture.HasExited){$fixture.Kill($true);Assert-True ($fixture.WaitForExit(5000)) 'HTTPS update fixture survived cleanup'}
   if($fixtureError -and $fixtureError.Wait(3000)){[IO.File]::WriteAllText((Join-Path $ReportDir 'fixture-stderr.log'),$fixtureError.Result,$Utf8)}
   $fixture.Dispose()
  }
 }catch{$failures.Add('Fixture cleanup: '+$_.Exception.Message)}
 try{
  if($trustAddAttempted){
   $trusted=@($store.Certificates.Find([Security.Cryptography.X509Certificates.X509FindType]::FindByThumbprint,$certificate.Thumbprint,$false))
   Assert-True ($trusted.Count -le 1 -and ($trusted.Count -eq 0 -or $trusted[0].GetRawCertDataString() -ceq $certificate.GetRawCertDataString())) 'Updater trust identity changed; refusing unrelated certificate removal'
   if($trusted.Count -eq 1){
    Write-UpdatePhase 'updater-trust-remove-begin'
    $store.Remove($certificate)
    Write-UpdatePhase 'updater-trust-remove-end'
   }
   Assert-True ($store.Certificates.Find([Security.Cryptography.X509Certificates.X509FindType]::FindByThumbprint,$certificate.Thumbprint,$false).Count -eq 0) 'Temporary update test trust was not removed'
  }
  $report.temporaryTrustRemoved=$true
 }catch{$failures.Add('Certificate cleanup: '+$_.Exception.Message)}
 if($store){$store.Close();$store.Dispose()}
 if($certificate){$certificate.Dispose()};if($key){$key.Dispose()}
 foreach($name in $names){[Environment]::SetEnvironmentVariable($name,$prior[$name],'Process')}
 try{Remove-Item -LiteralPath $scratch -Recurse -Force -ErrorAction Stop}catch{$failures.Add('Temporary fixture cleanup: '+$_.Exception.Message)}
 $report.errors=$failures.ToArray();$report.passed=$failures.Count -eq 0
 Write-Json (Join-Path $ReportDir 'update-result.json') $report
}
$report|ConvertTo-Json -Depth 10
if($failures.Count){throw ($failures -join '; ')}
