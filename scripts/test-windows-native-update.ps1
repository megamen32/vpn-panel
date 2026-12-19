param(
 [Parameter(Mandatory=$true)][string]$PayloadDir,
 [Parameter(Mandatory=$true)][string]$BaselineRuntime,
 [Parameter(Mandatory=$true)][string]$ExpectedCommit,
 [Parameter(Mandatory=$true)][string]$ReportDir,
 [switch]$VerifyLegacyMigrationFallback,
 [switch]$VerifyFreshFirstHandoff,
 [switch]$InterruptFreshBeforeHandoff
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
if($VerifyFreshFirstHandoff -and $VerifyLegacyMigrationFallback){throw 'Fresh handoff and legacy fallback are separate acceptance scenarios'}
if($InterruptFreshBeforeHandoff -and -not $VerifyFreshFirstHandoff){throw 'Actual interruption requires the disposable fresh handoff scenario'}
if(-not $IsWindows){throw 'Native updater acceptance requires Windows'}
if($env:GITHUB_ACTIONS -cne 'true' -or $env:RUNNER_ENVIRONMENT -cne 'github-hosted'){throw 'Native updater temporary trust requires a disposable GitHub-hosted runner'}
$principal=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if(-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Native updater temporary trust requires the hosted runner administrator context'}
. (Join-Path $PSScriptRoot 'fixtures/windows-powershell51-environment.ps1')
. (Join-Path $PSScriptRoot 'fixtures/windows-fresh-native-lifecycle.ps1')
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
 failureStage=$null;managedJobMismatch=$null
 freshFirstHandoff=$false;freshOldSelfExit=$false;freshNextRequestVerified=$false
 freshBaselineReadiness=$null;freshBaselineInspect=$null
 freshRoleTimeout=$null
 freshInterruptedActivationRecovered=$false
 baselineSourceCommit=$null;httpsAuthenticated=$false;baselineInstalled=$false
 modifiedDownloadRejected=$false;automaticUpgradePassed=$false;settingsPreserved=$false
 currentConsumersVerified=$false;interruptedJournalRecoveryPassed=$false
 temporaryTrustStore='LocalMachine\Root';temporaryTrustThumbprint=$null;temporaryTrustVerified=$false
 temporaryTrustRemoved=$false;ownedProcessesStopped=$false;passed=$false
}
$oldWatcher=$null;$nextWatcher=$null;
$stage='prepare';$fixture=$null;$fixtureOut=$null;$fixtureError=$null;$certificate=$null;$key=$null;$store=$null;$trustAddAttempted=$false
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
 Set-BezWindowsPowerShell51Environment $info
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
function Read-FreshRoleTimeoutEvidence($Prior,$PriorWatcher,[string]$RolePath,[string]$CandidateSha) {
 $runtime=$env:BEZ_RUNTIME_ROOT
 $pointer=Read-FreshRoleWitness (Join-Path $runtime 'current.json')
 $journal=Read-FreshRoleWitness (Join-Path $runtime 'update-journal.json')
 $pending=Read-FreshRoleWitness (Join-Path $app 'runtime-updater-handoff/pending.json')
 $role=Read-FreshRoleWitness $RolePath
 $witness=Get-FreshRoleTimeoutPhase $journal $pointer $pending $Prior $role
 $witness.priorWatcherAlive=-not $PriorWatcher.HasExited
 $witness.updateRequestPending=Test-Path -LiteralPath (Join-Path $app 'auto-update-request')
 $witness.candidateLaunchProofObserved=$false
 $witness.liveCandidateWithLaunchProofObserved=$false
 $directory=Join-Path $app 'runtime-updater-launches'
 $info=Get-Item -LiteralPath $directory -ErrorAction SilentlyContinue
 if($null -ne $info -and $info.PSIsContainer -and -not ($info.Attributes -band [IO.FileAttributes]::ReparsePoint)){
  foreach($path in @([IO.Directory]::EnumerateFiles($directory,'*.updater-launch.json')|Select-Object -First 16)){
   $proof=Read-FreshRoleWitness $path
   if($null -eq $proof -or $proof.schema -cne 'bez.windows.updater-launch.v1' -or
      $proof.role -cne 'updater-watcher' -or $proof.sourceCommit -cne $ExpectedCommit -or
      $proof.imageSha256 -cne $CandidateSha -or $proof.process.pid -eq $Prior.pid){continue}
   $witness.candidateLaunchProofObserved=$true
   $process=Get-Process -Id $proof.process.pid -ErrorAction SilentlyContinue
   if($null -ne $process){
    try{
     $actual=[string]$process.Path
     $recorded=([string]$proof.process.executable -replace '^\\\\\?\\','')
     if($actual -and $recorded -and [StringComparer]::OrdinalIgnoreCase.Equals($actual,$recorded) -and
        [uint64]$process.StartTime.ToUniversalTime().ToFileTimeUtc() -eq [uint64]$proof.process.created){
      $witness.liveCandidateWithLaunchProofObserved=$true
     }
    }finally{$process.Dispose()}
   }
  }
 }
 return $witness
}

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
# Optional separate hosted acceptance; never changes the automatic result.
. (Join-Path $PSScriptRoot 'fixtures/windows-native-legacy-migration.ps1')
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
function Invoke-OwnedLegacyMigrationFallback {
 $watcher='com.bezrabotnyi.bez-auto-update'
 $web='com.bezrabotnyi.bez-web';$tray='com.bezrabotnyi.bez-tray'
 Assert-True ((Read-Current).sourceCommit -ceq $ExpectedCommit) 'Fallback requires the previously recovered current pointer'
 Assert-True (-not (Test-Path -LiteralPath (Join-Path $app 'auto-update-request'))) 'Fallback cannot interrupt a pending update'
 $update=(Invoke-Native -File $bez -Arguments @('auto-update','status')).Stdout|ConvertFrom-Json
 Assert-True ($update.workerPid -eq $null -and $update.autoUpdateEnabled -eq $false) 'Fallback fixture requires an idle updater'
 $status=(Invoke-Native -File $bez -Arguments @('auto-update','migration-status')).Stdout|ConvertFrom-Json
 $prior=Read-ExactMigrationJob $watcher $beforePointer.target 'bez.exe'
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
 if($VerifyFreshFirstHandoff){
  [void][IO.Directory]::CreateDirectory($app)
  $local=[Uri]$origin
  Assert-True ($local.IsLoopback -and $local.Scheme -ceq 'https') 'Fresh fixture provision must stay on local HTTPS'
  $fixtureProvision=Get-Content -LiteralPath $provision -Raw|ConvertFrom-Json
  Write-Json (Join-Path $app 'native-client.json') @{
   schema='bez.native.client.v1';baseUrl=$local.GetLeftPart([UriPartial]::Authority)
   configToken=$fixtureProvision.configToken;version=$baseline.version
  }
  # Core bootstrap calls client_configuration() before creating the runtime.
  # Seed the same local-only client input as the real installer wrapper.
  $stage='fresh-baseline-bootstrap'
  [void](Invoke-Native -File $baselineBez -Arguments @('runtime','bootstrap',$BaselineRuntime,'--no-desktop') -Seconds 90)
 }else{
  $oldPayload=Join-Path $scratch 'baseline-payload'
  Copy-Item -LiteralPath $PayloadDir -Destination $oldPayload -Recurse
  foreach($name in @('bez.exe','bez-tray.exe','bez-native-xray.exe','bez-native-dns.exe','runtime-manifest.json')){
   Copy-Item -LiteralPath (Join-Path $BaselineRuntime $name) -Destination (Join-Path $oldPayload $name) -Force
  }
  $powershell=Join-Path $env:SystemRoot 'System32/WindowsPowerShell/v1.0/powershell.exe'
  [void](Invoke-Native -File $powershell -Arguments @('-NoLogo','-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',(Join-Path $PSScriptRoot 'desktop/bez-native-install.ps1'),'-PayloadDir',$oldPayload,'-ProvisionPath',$provision,'-ExpectedCommit',$baseline.sourceCommit,'-ExpectedVersion',$baseline.version,'-ExpectedPlatform',$baseline.platform,'-AppDir',$app,'-NoDesktop','-SkipConfigurationDownload') -Seconds 90)
 }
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
 if($VerifyFreshFirstHandoff){
  foreach($exe in @($baselineBez,$bez)){
   $proof=Invoke-Native -File $exe -Arguments @('auto-update','disposable-build-proof') -Seconds 10
   Assert-True ($proof.Stdout.Trim() -ceq 'bez.windows.fresh-updater.debug-fixture.v1') 'Both exact updater runtimes must be disposable Windows debug protocol builds'
  }
 }
 $stage='baseline-start'
 $baselineLaunch=Start-OldBaselineDesktop -Executable $baselineBez -Manifest (Join-Path $BaselineRuntime 'runtime-manifest.json') -App $app -Directory $ReportDir
 $report.baselineExecutableSha256=$baselineLaunch.executableSha256
 $report.baselineManifestSha256=$baselineLaunch.manifestSha256
 Assert-True ((Read-Current).sourceCommit -ceq $baseline.sourceCommit) 'Baseline start changed the authentic installed runtime'
 $state=$null;$baselineTray=$null
 # Disposable ARM64 debug A is not the optimized legacy release; give it the
 # normal native first-start web budget, without dropping any identity or
 # real tray readiness requirement.
 $baselineBudgetSeconds=if($VerifyFreshFirstHandoff -and $latest.platform -ceq 'windows-arm64'){15}else{5}
 $baselineTimer=[Diagnostics.Stopwatch]::StartNew()
 do{
  try{$state=Invoke-RestMethod -Uri 'http://127.0.0.1:28110/api/v1/state' -TimeoutSec 2 -NoProxy}catch{$state=$null}
  if($state){
   Assert-True ($state.sourceCommit -ceq $baseline.sourceCommit -and $state.clientVersion -ceq $baseline.version -and $state.runtimeEngine -ceq 'rust' -and $state.connection -ceq 'off') 'Baseline Web API served another release or enabled the connection'
   try {
    $inspection=Invoke-Native -File (Join-Path $BaselineRuntime 'bez-tray.exe') -Arguments @('--inspect') -Seconds 2 -AllowFailure
   }catch{
    if($VerifyFreshFirstHandoff -and $_.Exception.Message -ceq 'Native updater command timed out'){
     $report.freshBaselineInspect=Get-FreshTrayInspectOutcome -ExitCode $null -Stderr '' -TimedOut
    }
    throw
   }
   if($VerifyFreshFirstHandoff){
    $report.freshBaselineInspect=Get-FreshTrayInspectOutcome $inspection.Code $inspection.Stderr
   }
   if($inspection.Code -eq 0){$baselineTray=$inspection.Stdout|ConvertFrom-Json}
  }
  if($VerifyFreshFirstHandoff){
   $report.freshBaselineReadiness=Get-FreshConsumerReadiness ($null -ne $state) $baselineTray
   if($report.freshBaselineReadiness.ready -and $baselineTimer.Elapsed.TotalSeconds -le $baselineBudgetSeconds){break}
  }elseif($state -and $baselineTray -and $baselineTray.nativeIconRegistered -eq $true -and $baselineTray.apiConnected -eq $true){
   break
  }
  if($baselineTimer.Elapsed.TotalSeconds -gt $baselineBudgetSeconds){throw 'Authentic baseline consumers did not become ready'}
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
 if($VerifyFreshFirstHandoff){
  $rolePath=Join-Path $app 'runtime-jobs/com.bezrabotnyi.bez-auto-update.json'
  $oldRole=Get-Content -LiteralPath $rolePath -Raw|ConvertFrom-Json
  $oldWatcher=Get-Process -Id $oldRole.pid -ErrorAction Stop
  [void]$oldWatcher.Handle
  $oldBirth=[uint64]$oldWatcher.StartTime.ToUniversalTime().ToFileTimeUtc()
  Assert-True ($oldBirth -eq [uint64]$oldRole.created) 'Exact baseline watcher is no longer the registered process'
  $oldReceipt=Join-Path $app ('runtime-updater-launches/'+$oldRole.created+'.updater-launch.json')
  $oldProof=Get-Content -LiteralPath $oldReceipt -Raw|ConvertFrom-Json
  Assert-True ($oldProof.role -ceq 'updater-watcher' -and $oldProof.sourceCommit -ceq $baseline.sourceCommit -and $oldProof.process.pid -eq $oldRole.pid -and [uint64]$oldProof.process.created -eq $oldBirth) 'Baseline lacks an exact live role-bound launch receipt'
 }
 [void](Invoke-Native -File $baselineBez -Arguments @('auto-update','check'))
 $available=(Invoke-Native -File $baselineBez -Arguments @('auto-update','status')).Stdout|ConvertFrom-Json
 Assert-True ($available.updateAvailable -eq $true -and $available.latestSourceCommit -ceq $ExpectedCommit) 'Updater did not discover the authentic newer source'
 $rejected=Invoke-Native -File $baselineBez -Arguments @('upgrade') -Seconds 90 -AllowFailure
 Assert-True ($rejected.Code -ne 0 -and ($rejected.Stderr+$rejected.Stdout) -match 'verification failed') 'Modified HTTPS artifact was not rejected by the native updater'
 Assert-True ((Read-Current).sourceCommit -ceq $baseline.sourceCommit) 'Rejected update changed the runtime pointer'
 Assert-True ((Settings-Hash) -ceq $preserved) 'Rejected update changed settings'
 $report.modifiedDownloadRejected=$true

 if($InterruptFreshBeforeHandoff){
  $stage='fresh-genuine-interrupted-activation'
  $crash=Invoke-Native -File $bez -Arguments @('runtime','disposable-interrupt-activation',$PayloadDir,'--expected',$baseline.sourceCommit) -Seconds 90 -AllowFailure
  Assert-True ($crash.Code -eq 47) 'Disposable installer did not exit at the real activating callback'
  $journalFile=Join-Path $env:BEZ_RUNTIME_ROOT 'update-journal.json'
  $interrupted=Get-Content -LiteralPath $journalFile -Raw|ConvertFrom-Json
  $interruptedPointer=Get-Content -LiteralPath (Join-Path $env:BEZ_RUNTIME_ROOT 'current.json') -Raw|ConvertFrom-Json
  Assert-True ($interrupted.phase -ceq 'activating' -and $interrupted.next -ceq $interruptedPointer.target -and $interrupted.previous -ceq $beforePointer.target -and (Read-Current).sourceCommit -ceq $ExpectedCommit) 'Real interruption did not leave the original activating journal and candidate pointer'
  $restored=(Invoke-Native -File $bez -Arguments @('runtime','recover') -Seconds 60).Stdout|ConvertFrom-Json
  Assert-True ($restored.recovered -eq $true -and (Read-Current).sourceCommit -ceq $baseline.sourceCommit) 'Real interruption did not restore exact A'
  $rolledBack=Get-Content -LiteralPath $journalFile -Raw|ConvertFrom-Json
  $second=(Invoke-Native -File $bez -Arguments @('runtime','recover') -Seconds 60).Stdout|ConvertFrom-Json
  Assert-True ($rolledBack.phase -ceq 'rolledBack' -and $rolledBack.next -ceq $interrupted.next -and $rolledBack.previous -ceq $interrupted.previous -and $second.recovered -eq $false) 'Genuine journal rollback was not idempotent'
  [void](Invoke-Native -File $baselineBez -Arguments @('runtime','start') -Seconds 35)
  $preservedRole=Get-Content -LiteralPath $rolePath -Raw|ConvertFrom-Json
  Assert-True (-not $oldWatcher.HasExited -and $preservedRole.pid -eq $oldRole.pid -and [uint64]$preservedRole.created -eq $oldBirth -and (Settings-Hash) -ceq $preserved) 'Real recovery changed the owned A watcher or settings before A-to-B handoff'
  $report.freshInterruptedActivationRecovered=$true
 }

 [IO.File]::WriteAllText($mode,'valid',$Utf8)
 $stage='automatic-upgrade'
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

 if($VerifyFreshFirstHandoff){
  $stage='fresh-first-handoff'
  $until=[DateTime]::UtcNow.AddSeconds(25)
  do{
   $role=Get-Content -LiteralPath $rolePath -Raw|ConvertFrom-Json
   if($role.pid -ne $oldRole.pid){break}
   if([DateTime]::UtcNow -gt $until){
    try{$report.freshRoleTimeout=Read-FreshRoleTimeoutEvidence $oldRole $oldWatcher $rolePath $latest.artifacts.bez.sha256}
    catch{$report.freshRoleTimeout=[ordered]@{available=$false}}
    throw 'Fresh updater did not durably replace the old watcher role'
   }
   Start-Sleep -Milliseconds 100
  }while($true)
  $nextWatcher=Get-Process -Id $role.pid -ErrorAction Stop
  [void]$nextWatcher.Handle
  $nextBirth=[uint64]$nextWatcher.StartTime.ToUniversalTime().ToFileTimeUtc()
  $proof=Get-Content -LiteralPath (Join-Path $app ('runtime-updater-launches/'+$role.created+'.updater-launch.json')) -Raw|ConvertFrom-Json
  $pointer=Get-Content -LiteralPath (Join-Path $env:BEZ_RUNTIME_ROOT 'current.json') -Raw|ConvertFrom-Json
  $expectedExe=Join-Path (Join-Path $env:BEZ_RUNTIME_ROOT $pointer.target) 'bez.exe'
  $livePath=[IO.Path]::GetFullPath($nextWatcher.Path)
  Assert-True ((Read-Current).sourceCommit -ceq $ExpectedCommit -and $nextBirth -eq [uint64]$role.created -and [StringComparer]::OrdinalIgnoreCase.Equals($livePath,[IO.Path]::GetFullPath($expectedExe))) 'New watcher is not the exact live verified release'
  Assert-True ($proof.role -ceq 'updater-watcher' -and $proof.sourceCommit -ceq $ExpectedCommit -and $proof.process.pid -eq $role.pid -and [uint64]$proof.process.created -eq $nextBirth) 'New watcher lacks the exact committed role launch receipt'
  $journal=Get-Content -LiteralPath (Join-Path $env:BEZ_RUNTIME_ROOT 'update-journal.json') -Raw|ConvertFrom-Json
  $claim=(Get-Content -LiteralPath (Join-Path $app 'runtime-updater-handoff/pending.json') -Raw|ConvertFrom-Json).claim
  Assert-True ($journal.phase -ceq 'committed' -and $journal.next -ceq $pointer.target -and $claim.oldPid -eq $oldRole.pid -and [uint64]$claim.oldCreated -eq $oldBirth -and [string]$claim.transactionId -cmatch '^[0-9a-f]{32}$') 'Fresh role was not transferred under the authentic committed journal'
  $report.freshFirstHandoff=$true
  Assert-True ($oldWatcher.WaitForExit(5000) -and $oldWatcher.ExitCode -eq 0) 'Prior owned watcher did not exit its own loop cleanly'
  $report.freshOldSelfExit=$true
  $authenticatedBefore=@(Get-Content -LiteralPath $audit|ForEach-Object {$_|ConvertFrom-Json}|Where-Object {$_.authenticated}).Count
  [void](Invoke-Native -File $bez -Arguments @('auto-update','now'))
  $until=[DateTime]::UtcNow.AddSeconds(25)
  do{
   Start-Sleep -Milliseconds 100
   $authenticatedAfter=@(Get-Content -LiteralPath $audit|ForEach-Object {$_|ConvertFrom-Json}|Where-Object {$_.authenticated}).Count
   if($authenticatedAfter -gt $authenticatedBefore -and -not (Test-Path -LiteralPath (Join-Path $app 'auto-update-request'))){break}
   if([DateTime]::UtcNow -gt $until){throw 'Fresh watcher did not process the next authenticated request'}
  }while($true)
  $liveRole=Get-Content -LiteralPath $rolePath -Raw|ConvertFrom-Json
  Assert-True (-not $nextWatcher.HasExited -and $liveRole.pid -eq $role.pid -and [uint64]$liveRole.created -eq $nextBirth -and (Settings-Hash) -ceq $preserved) 'Fresh watcher ownership or settings changed during the next request'
  $report.freshNextRequestVerified=$true
 }else{
  # Simulate a crash after a real candidate pointer switch, then exercise the
  # normal recovery command. Both release identities and executables are genuine.
  $accepted=Get-Content -LiteralPath (Join-Path $env:BEZ_RUNTIME_ROOT 'current.json') -Raw|ConvertFrom-Json
  Write-Json (Join-Path $env:BEZ_RUNTIME_ROOT 'update-journal.json') @{phase='activating';next=$beforePointer.target;previous=$accepted.target}
  Write-Json (Join-Path $env:BEZ_RUNTIME_ROOT 'current.json') $beforePointer
  $stage='recover-journal'
  $recovery=(Invoke-Native -File $bez -Arguments @('runtime','recover') -Seconds 60).Stdout|ConvertFrom-Json
  Assert-True ($recovery.recovered -eq $true -and (Read-Current).sourceCommit -ceq $ExpectedCommit) 'Interrupted activation recovery did not restore the accepted pointer'
  $stage='restart-after-journal-recovery'
  [void](Invoke-Native -File $bez -Arguments @('runtime','start'))
  $stage='verify-recovery'
  Verify-Consumers
  Assert-True ((Settings-Hash) -ceq $preserved) 'Journal recovery changed settings'
  $report.interruptedJournalRecoveryPassed=$true
 }
}catch{
 $report.failureStage=$stage
 if($_.Exception.Message -cmatch 'managed-job release mismatch: (web|tray|updater)(?="|\s|$)'){
  $report.managedJobMismatch=$Matches[1]
 }
 $failures.Add($_.Exception.Message)
 if($VerifyLegacyMigrationFallback -and $report.failureStage -ceq 'restart-after-journal-recovery' -and
    $report.managedJobMismatch -ceq 'updater'){
  $fallback=[pscustomobject]@{schema='bez.windows.updater-fallback-acceptance.v1';passed=$false;error='legacy-fallback-not-verified'}
  try { $fallback=Invoke-OwnedLegacyMigrationFallback }
  catch { $failures.Add('Separate legacy migration fallback was not verified') }
  try { Write-Json (Join-Path $ReportDir 'legacy-fallback-result.json') $fallback }
  catch { $failures.Add('Separate legacy migration fallback receipt could not be written') }
 }
}finally{
 if($oldWatcher){$oldWatcher.Dispose()}
 if($nextWatcher){$nextWatcher.Dispose()}
 try{
  if(Test-Path -LiteralPath (Join-Path $app 'runtime')){
   if($VerifyFreshFirstHandoff){
    Stop-FreshOwnedJobs {
     param([int]$seconds)
     Invoke-Native -File $bez -Arguments @('runtime','stop') -Seconds $seconds -AllowFailure
    } {param([int]$ms) Start-Sleep -Milliseconds $ms}
   }else{[void](Invoke-Native -File $bez -Arguments @('runtime','stop') -Seconds 30)}
  }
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
 $resultName=if($VerifyFreshFirstHandoff){'fresh-first-handoff-result.json'}else{'update-result.json'}
 Write-Json (Join-Path $ReportDir $resultName) $report
}
$report|ConvertTo-Json -Depth 10
if($failures.Count){throw ($failures -join '; ')}
