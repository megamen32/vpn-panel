$ErrorActionPreference='Stop'
if(-not $IsWindows -or $env:GITHUB_ACTIONS -cne 'true' -or $env:RUNNER_ENVIRONMENT -cne 'github-hosted' -or $env:GITHUB_REPOSITORY -cne 'megamen32/vpn-panel'){
 throw 'This A/B diagnostic is restricted to the disposable public GitHub-hosted runner'
}
if($env:GITHUB_SHA -cnotmatch '^[0-9a-f]{40}$'){throw 'Exact action source identity is required'}
$fixtures=[ordered]@{
 'windows-native-desktop.ps1'='cf94a0930e696b8051fad5889e44c0904598504b02b5d0dbe0cfac896e64d93f'
 'windows-native-notification.ps1'='a10274b50e4661f021284e049fe398fa892b634ba1a7186bd77b5e23efbeb4e1'
}
foreach($name in $fixtures.Keys){
 if((Get-FileHash -LiteralPath (Join-Path $PSScriptRoot $name) -Algorithm SHA256).Hash.ToLowerInvariant() -cne $fixtures[$name]){throw 'The frozen independent Shell fixture changed'}
}
. (Join-Path $PSScriptRoot 'windows-shell-diagnostic.ps1') -DefinitionsOnly
Initialize-ShellDiagnostic
$directory=Join-Path $env:RUNNER_TEMP 'bez-shell-privacy-ab'
if(Test-Path -LiteralPath $directory){throw 'Preserve the previous A/B evidence directory'}
[void][IO.Directory]::CreateDirectory($directory)
$report=[ordered]@{schema='bez.windows.privacy.shell.ab.v1';actionHead=$env:GITHUB_SHA;fixtureSourceCommit='22e80881f7a73a28d3769ba6fb80fe1d50bdb148';fixtureSha256=$fixtures;runId=$env:GITHUB_RUN_ID;runAttempt=$env:GITHUB_RUN_ATTEMPT;releaseAcceptance=$false;state='starting';beforeProbe=$null;afterProbe=$null;privacyWorkerExit=$null;causalityProved=$false;observations=@();errors=@()}
function Write-AbReport {
 $bytes=[Text.UTF8Encoding]::new($false).GetBytes(($report|ConvertTo-Json -Depth 14))
 if($bytes.Length -gt 262144){throw 'A/B metadata exceeded its fixed bound'}
 [IO.File]::WriteAllBytes((Join-Path $directory 'privacy-shell-ab.json'),$bytes)
}
function Save-AbObservation([ValidateSet('before','after')][string]$Phase){
 $context=[BezShellDiagnostic]::Observe()
 $name='desktop-'+$Phase+'.bmp';[BezShellDiagnostic]::Screenshot((Join-Path $directory $name))
 $report.observations+=@{phase=$Phase;context=$context;screenshot=$name;sha256=(Get-FileHash -LiteralPath (Join-Path $directory $name) -Algorithm SHA256).Hash.ToLowerInvariant()}
 Write-AbReport
 return $context
}
function Invoke-FrozenAbProbe([ValidateSet('before','after')][string]$Phase){
 $receipt=Join-Path $directory ('desktop-fixture-'+$Phase+'.json')
 $result=[ordered]@{passed=$false;cleanupPassed=$false;receipt=[IO.Path]::GetFileName($receipt);error=$null}
 try{
  & (Join-Path $PSScriptRoot 'windows-native-desktop.ps1') -Action Start -Receipt $receipt
  $result.passed=$true
 }catch{$result.error=@{type=$_.Exception.GetType().FullName;hresult=$_.Exception.HResult}}
 finally{
  try{
   & (Join-Path $PSScriptRoot 'windows-native-desktop.ps1') -Action Stop -Receipt $receipt
   $result.cleanupPassed=$true
  }catch{$result.error=@{type=$_.Exception.GetType().FullName;hresult=$_.Exception.HResult}}
 }
 return [pscustomobject]$result
}
Write-AbReport
try{
 $before=Save-AbObservation 'before'
 $report.beforeProbe=Invoke-FrozenAbProbe 'before';Write-AbReport
 if(-not $report.beforeProbe.cleanupPassed){throw 'The before-probe did not clean up its owned fixture'}
 if($report.beforeProbe.passed){$report.state='not-reproduced'}
 else{
  $current=[BezShellDiagnostic]::Observe()
  if($current.processArchitecture -cne 'Arm64' -or $current.osArchitecture -cne 'Arm64' -or $current.station -cne 'WinSta0' -or $current.desktop -cne 'Default' -or $current.inputDesktop -cne 'Default' -or $current.sessionState -ne 0){throw 'The observed native ARM64 interactive desktop prerequisite is absent'}
  if($current.shell.id -ne $before.shell.id -or $current.shell.createdLow -ne $before.shell.createdLow -or $current.shell.createdHigh -ne $before.shell.createdHigh -or $current.shell.sessionId -ne $current.process.sessionId){throw 'The Shell identity changed before intervention'}
  $window=$current.foreground
  if($null -eq $window -or $window.className -cne 'Windows.UI.Core.CoreWindow' -or $window.process.imageName -cne 'WWAHost.exe' -or $window.process.sessionId -ne $current.process.sessionId -or $window.process.processMachine -ne 0 -or $window.process.nativeMachine -ne 43620){throw 'The visually confirmed native privacy window is not present'}
  if($window.handle -ne $before.foreground.handle -or $window.process.id -ne $before.foreground.process.id -or $window.process.createdLow -ne $before.foreground.process.createdLow -or $window.process.createdHigh -ne $before.foreground.process.createdHigh){throw 'The observed privacy window identity changed'}
  if(@($current.windows | Where-Object {$_.className -ceq 'Shell_OOBEProxy' -and $_.process.id -eq $current.shell.id -and $_.visible}).Count -ne 1){throw 'A unique observed Shell privacy proxy is required'}
  $created=([long]$window.process.createdHigh * 4294967296L)+[long]$window.process.createdLow
  $worker=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
  if(-not (Test-Path -LiteralPath $worker)){throw 'The Windows UI Automation host is unavailable'}
  $report.state='privacy-intervention';Write-AbReport
  & $worker -NoLogo -NoProfile -NonInteractive -Mta -File (Join-Path $PSScriptRoot 'windows-privacy-uia-worker.ps1') -WindowHandle $window.handle -ExpectedOwner $window.process.id -ExpectedCreation $created -ExpectedSession $current.process.sessionId -Receipt (Join-Path $directory 'privacy-uia.json')
  $report.privacyWorkerExit=$LASTEXITCODE;Write-AbReport
  if($LASTEXITCODE -ne 0){throw 'The bounded privacy worker aborted'}
  $uia=Get-Content -LiteralPath (Join-Path $directory 'privacy-uia.json') -Raw|ConvertFrom-Json
  if($uia.state -cne 'completed' -or $uia.actionHead -cne $env:GITHUB_SHA -or $uia.runId -cne $env:GITHUB_RUN_ID -or $uia.releaseAcceptance -ne $false){throw 'The privacy worker did not produce an exact completed diagnostic receipt'}
  $report.state='privacy-completed'
 }
}catch{
 $report.state='aborted';$report.errors+=@{phase='intervention';type=$_.Exception.GetType().FullName;hresult=$_.Exception.HResult;reason=$_.Exception.Message}
}finally{
 try{
  $after=Save-AbObservation 'after'
  if($report.state -ceq 'privacy-completed'){
   if(@($after.windows | Where-Object {$_.className -ceq 'Shell_OOBEProxy' -and $_.visible}).Count -ne 0){throw 'The first-logon proxy remained visible'}
   if($null -eq $after.foreground -or $after.foreground.process.imageName -cnotin @('explorer.exe','WindowsTerminal.exe','hosted-compute-agent','hosted-compute-agent.exe','wsl.exe','conhost.exe','pwsh.exe','powershell.exe')){throw 'An unknown, account, restart or security window followed privacy completion'}
  }
 }catch{$report.errors+=@{phase='after-observation';type=$_.Exception.GetType().FullName;hresult=$_.Exception.HResult}}
 $report.afterProbe=Invoke-FrozenAbProbe 'after'
 $report.causalityProved=($report.state -ceq 'privacy-completed' -and -not $report.beforeProbe.passed -and $report.beforeProbe.cleanupPassed -and $report.afterProbe.passed -and $report.afterProbe.cleanupPassed -and $report.errors.Count -eq 0)
 Write-AbReport
}
if(-not $report.afterProbe.passed -or -not $report.afterProbe.cleanupPassed -or $report.state -ceq 'aborted' -or $report.errors.Count -ne 0){throw 'A/B diagnostic failed; preserved evidence is not product acceptance'}
Write-Host ('Privacy Shell A/B: state='+$report.state+'; causalityProved='+$report.causalityProved+'; releaseAcceptance=False')
