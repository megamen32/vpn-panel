function Get-FreshConsumerReadiness([bool]$WebIdentityVerified,$Tray) {
 $trayReturned=$null -ne $Tray
 $nativeRenderer=$trayReturned -and $Tray.renderer -ceq 'rust-win32'
 $registered=$trayReturned -and $Tray.nativeIconRegistered -eq $true
 $connected=$trayReturned -and $Tray.apiConnected -eq $true
 [ordered]@{
  webIdentityVerified=$WebIdentityVerified;trayInspectReturned=$trayReturned
  trayNativeRenderer=$nativeRenderer;trayRegistered=$registered;trayApiConnected=$connected
  ready=$WebIdentityVerified -and $nativeRenderer -and $registered -and $connected
 }
}

function Stop-FreshOwnedJobs([scriptblock]$Stop,[scriptblock]$Pause) {
 # Retry only the exact Win32 sharing violation raised by lock_job. The real
 # runtime stop command still verifies ownership on each attempt. A bounded
 # retry inside its old 30-second budget doesn't make any failed stop pass.
 $watch=[Diagnostics.Stopwatch]::StartNew()
 $delays=@(100,250,450)
 for($i=0;$i -le $delays.Count;$i++){
  $seconds=[int][Math]::Floor(30 - $watch.Elapsed.TotalSeconds)
  if($i -eq 0){$seconds=30}
  if($seconds -lt 1){throw 'Fresh owned runtime stop exceeded its original 30-second budget'}
  $result=& $Stop $seconds
  if($result.Code -eq 0){return}
  $isManagedSharingViolation=$result.Stderr -cmatch '^\s*Error:\s*"managed job is busy: [^\r\n]*\(os error 32\)"\s*$'
  if(-not $isManagedSharingViolation -or $i -eq $delays.Count){throw ('Fresh owned runtime stop failed: '+([string]$result.Stderr).Trim())}
  & $Pause $delays[$i]
 }
}

function Get-FreshTrayInspectOutcome([int]$ExitCode,[AllowEmptyString()][string]$Stderr) {
 # Include only established categories and bounded observations from the
 # native inspector. Never publish raw diagnostics or arbitrary shell text.
 $outcome=[ordered]@{
  kind='unclassified';registered=$null;alive=$null
  notificationAreaPresent=$null;ageClass=$null
 }
 if($ExitCode -eq 0){$outcome.kind='succeeded';return $outcome}
 if($ExitCode -eq 64){$outcome.kind='client-environment-rejected';return $outcome}
 if([string]::IsNullOrWhiteSpace($Stderr)){$outcome.kind='no-native-diagnostic';return $outcome}
 if($Stderr.Length -gt 1024){return $outcome}
 $line=$Stderr.Trim()
 if($line -cmatch '^bez-tray: native Windows tray unavailable: registered=(true|false), alive=(true|false), ageMs=([0-9]{1,20}), notificationAreaPresent=(true|false), shellOperation=[^\r\n]{1,64}$'){
  [uint64]$age=0
  if(-not [uint64]::TryParse($Matches[3],[ref]$age)){return $outcome}
  $outcome.kind='native-tray-unavailable'
  $outcome.registered=$Matches[1] -ceq 'true'
  $outcome.alive=$Matches[2] -ceq 'true'
  $outcome.notificationAreaPresent=$Matches[4] -ceq 'true'
  $outcome.ageClass=if($age -gt 30000){'stale'}else{'fresh'}
 }elseif($line -cmatch '^bez-tray: [^\r\n]+\(os error [23]\)$'){
  $outcome.kind='receipt-missing'
 }elseif($line -cmatch '^bez-tray: [^\r\n]+\(os error 32\)$'){
  $outcome.kind='receipt-sharing-violation'
 }elseif($line -cmatch '^bez-tray: (invalid tray PID|missing tray timestamp|tray receipt exceeds limit|Bez state must not be a reparse point)$'){
  $outcome.kind='receipt-invalid'
 }
 return $outcome
}
