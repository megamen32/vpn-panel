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
