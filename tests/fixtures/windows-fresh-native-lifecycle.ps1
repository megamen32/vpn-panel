param([Parameter(Mandatory=$true)][string]$HelperPath)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
. $HelperPath
$busy='Error: "managed job is busy: The process cannot access the file because it is being used by another process. (os error 32)"'
$script:calls=0
$script:delays=@()
function Next-Stop([int]$seconds){
 if($seconds -lt 1 -or $seconds -gt 30){throw 'Stop attempt escaped its original bound'}
 $script:calls++
 if($script:calls -lt 3){return [pscustomobject]@{Code=1;Stderr=$busy}}
 return [pscustomobject]@{Code=0;Stderr=''}
}
Stop-FreshOwnedJobs {param($seconds) Next-Stop $seconds} {param($ms) $script:delays+=@($ms)}
if($script:calls -ne 3 -or ($script:delays -join ',') -cne '100,250'){throw 'Verified managed-job sharing not retried as specified'}
$script:calls=0
$didFail=$false
try {
 Stop-FreshOwnedJobs {param($seconds) $script:calls++;[pscustomobject]@{Code=1;Stderr='Error: "refusing to stop unverified job"'}} {throw 'Must not retry an identity refusal'}
}catch{$didFail=$_.Exception.Message.Contains('refusing to stop unverified job')}
if(-not $didFail -or $script:calls -ne 1){throw 'Identity refusal was hidden or retried'}
$script:calls=0
$didFail=$false
try {
 Stop-FreshOwnedJobs {param($seconds) $script:calls++;[pscustomobject]@{Code=1;Stderr=$busy}} {param($ms)}
}catch{$didFail=$_.Exception.Message.Contains('os error 32')}
if(-not $didFail -or $script:calls -ne 4){throw 'Persistent sharing must remain a bounded hard failure'}
$pending=Get-FreshConsumerReadiness $true ([pscustomobject]@{renderer='rust-win32';nativeIconRegistered=$true;apiConnected=$false})
$ready=Get-FreshConsumerReadiness $true ([pscustomobject]@{renderer='rust-win32';nativeIconRegistered=$true;apiConnected=$true})
$wrong=Get-FreshConsumerReadiness $true ([pscustomobject]@{renderer='fake';nativeIconRegistered=$true;apiConnected=$true})
$missing=Get-FreshConsumerReadiness $false $null
if($pending.ready -or -not $pending.trayRegistered -or $pending.trayApiConnected -or -not $ready.ready -or $wrong.ready -or $missing.ready){throw 'Readiness no longer distinguishes authentic complete web/tray proof'}

$missing=Get-FreshTrayInspectOutcome 1 'bez-tray: The system cannot find the file specified. (os error 2)'
$unregistered=Get-FreshTrayInspectOutcome 1 'bez-tray: native Windows tray unavailable: registered=false, alive=true, ageMs=42, notificationAreaPresent=false, shellOperation="add"'
$stale=Get-FreshTrayInspectOutcome 1 'bez-tray: native Windows tray unavailable: registered=true, alive=true, ageMs=30001, notificationAreaPresent=true, shellOperation="modify"'
$unknown=Get-FreshTrayInspectOutcome 7 'synthetic secret token private/local/path'
$envBad=Get-FreshTrayInspectOutcome 64 'synthetic private URL'
if($missing.kind -cne 'receipt-missing' -or $unregistered.kind -cne 'native-tray-unavailable' -or
   $unregistered.registered -or -not $unregistered.alive -or $unregistered.notificationAreaPresent -or
   $unregistered.ageClass -cne 'fresh' -or $stale.ageClass -cne 'stale' -or
   $envBad.kind -cne 'client-environment-rejected' -or $unknown.kind -cne 'unclassified' -or
   ($unknown|ConvertTo-Json -Compress) -match 'secret|private|path'){
 throw 'Inspect result did not preserve the precise reason without disclosing raw context'
}
