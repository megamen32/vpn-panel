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

function Get-BoundedFreshTrayErrorLine([AllowEmptyString()][string]$Stderr) {
 $line=[regex]::Match($Stderr,'[^\r\n]+').Value
 if($line.Length -gt 4096){$line=$line.Substring(0,4096)}
 $line=$line -replace '\x1b\[[0-?]*[ -/]*[@-~]',''
 $line=$line -replace '[\x00-\x1f\x7f]',' '
 $line=$line -replace '(?i)\b(?:[a-z][a-z0-9+.-]*://|www\.)[^\s;<>''"]+','[url]'
 $line=$line -replace '(?i)(?:(?<![a-z0-9])[a-z]:[\\/]|\\\\[^\s;]+|(?<![A-Za-z0-9])/(?![ /]))[^;]*?(?=\s+\(os error [0-9]+\)|$|;)','[path]'
 $line=$line -replace '(?i)\b(?:bearer|basic)\s+[^\s;,]+','[credential]'
 $line=$line -creplace '\b[A-Z_][A-Z0-9_]{2,}\s*=\s*(?:"[^"]*"|''[^'']*''|[^;,\r\n]+)','[value]'
 $line=$line -replace '(?i)\b(?:secret|token|password|passwd|authorization|credential|apikey|api_key)\b\s*(?:[:=]\s*)?[^;,\r\n]*','[redacted]'
 $line=$line -replace '(?i)%[A-Z_][A-Z0-9_]*%|\$env:[A-Z_][A-Z0-9_]*|\$\{[A-Z_][A-Z0-9_]*\}','[environment]'
 $line=$line -replace '"[^"]*"|''[^'']*''','[detail]'
 $line=$line -replace '\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b','[contact]'
 $line=$line -replace '(?i)\b(?:ghp_|github_pat_|sk-|akia|xox)[A-Za-z0-9_-]{10,}','[credential]'
 $line=$line -replace '(?<![A-Za-z0-9])(?=[A-Za-z0-9_+=./-]{16,})(?=[A-Za-z0-9_+=./-]*[0-9])[A-Za-z0-9_+=./-]+','[value]'
 $line=($line -replace '\s+',' ').Trim()
 if($line.Length -gt 220){$line=$line.Substring(0,220)}
 return $line
}

function Get-FreshTrayInspectOutcome([Nullable[int]]$ExitCode,[AllowEmptyString()][string]$Stderr,[switch]$TimedOut) {
 # Include only established categories and bounded observations from the
 # native inspector. Never publish raw diagnostics or arbitrary shell text.
 $outcome=[ordered]@{
  kind='unclassified';registered=$null;alive=$null
  notificationAreaPresent=$null;ageClass=$null
  exitCode=$ExitCode;timedOut=[bool]$TimedOut;osError=$null;errorLine=$null
 }
 if($TimedOut){$outcome.kind='timed-out';return $outcome}
 if($ExitCode -eq 0){$outcome.kind='succeeded';return $outcome}
 $outcome.errorLine=Get-BoundedFreshTrayErrorLine $Stderr
 if($outcome.errorLine -cmatch '\(os error ([0-9]{1,9})\)'){
  $outcome.osError=[int]$Matches[1]
 }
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

function Get-FreshRoleTimeoutPhase($Journal,$Pointer,$Pending,$Prior,$Role) {
 $phase=if($null -eq $Journal){'missing'}elseif($Journal.phase -cin @('activating','committed','rolledBack')){$Journal.phase}else{'unrecognized'}
 $samePrior=$null -ne $Role -and $Role.pid -eq $Prior.pid -and [uint64]$Role.created -eq [uint64]$Prior.created
 $observedClaim=$null -ne $Pending -and $Pending.schema -ceq 'bez.windows.updater-handoff.v1' -and $null -ne $Pending.claim
 $ack=$null
 if($observedClaim){$ack=$Pending.acknowledgment}
 [ordered]@{
  transactionPhase=$phase
  journalMatchesCurrent=$null -ne $Journal -and $null -ne $Pointer -and $Journal.next -ceq $Pointer.target
  canonicalOwner=$(if($null -eq $Role){'missing'}elseif($samePrior){'prior'}else{'changed'})
  claimObserved=$observedClaim
  claimMatchesPrior=$observedClaim -and $Pending.claim.oldPid -eq $Prior.pid -and [uint64]$Pending.claim.oldCreated -eq [uint64]$Prior.created
  acknowledgmentObserved=$null -ne $ack
  acknowledgmentMatchesRole=$null -ne $ack -and $null -ne $Role -and $ack.candidatePid -eq $Role.pid -and [uint64]$ack.candidateCreated -eq [uint64]$Role.created
 }
}

function Read-FreshRoleWitness([string]$Path) {
 try{
  $item=Get-Item -LiteralPath $Path -ErrorAction Stop
  if($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $item.Length -gt 8192){return $null}
  [IO.File]::ReadAllText($item.FullName)|ConvertFrom-Json
 }catch{return $null}
}
