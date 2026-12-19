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
