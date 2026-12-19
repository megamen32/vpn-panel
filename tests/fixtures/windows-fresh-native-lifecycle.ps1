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

$line=Get-FreshTrayInspectOutcome -1073741515 ('bez-tray: cannot load C:\Users\Private Name\secret.dll (os error 126)'+[Environment]::NewLine+'discarded second line')
if($line.exitCode -ne -1073741515 -or $line.osError -ne 126 -or
   $line.errorLine -cne 'bez-tray: cannot load [path] (os error 126)' -or
   $line.errorLine -match 'Private|secret|discarded'){throw 'Native exit code and safe loader failure no longer survive classification'}
$secrets=Get-FreshTrayInspectOutcome 1 'error https://user:pass@example.invalid/private; TOKEN=aa bb cc; Bearer verySecretToken; %USERPROFILE%; `$env:SECRET; "private raw text"'
if($secrets.errorLine -match 'example.invalid|verySecretToken|USERPROFILE|SECRET|private raw text|aa bb cc'){throw 'Raw URL, token, quote or environment survived the bounded report'}
$unix=Get-FreshTrayInspectOutcome 1 'cannot read /home/synthetic-private/fixture.json (os error 13)'
if($unix.errorLine -ne 'cannot read [path] (os error 13)'){throw 'Absolute paths must not be reported'}
$timeout=Get-FreshTrayInspectOutcome -ExitCode $null -Stderr '' -TimedOut
if(-not $timeout.timedOut -or $null -ne $timeout.exitCode -or $timeout.kind -ne 'timed-out'){throw 'Timeout must remain distinct from an observed process exit'}
$limit=Get-FreshTrayInspectOutcome 1 ('a sentence. '*100)
if($limit.errorLine.Length -gt 220){throw 'Diagnostic exceeded its explicit bound'}

$old=[pscustomobject]@{pid=7;created=42}
$journal=[pscustomobject]@{phase='committed';next='synthetic/candidate'}
$pointer=[pscustomobject]@{target='synthetic/candidate'}
$ack=[pscustomobject]@{candidatePid=8;candidateCreated=43}
$pending=[pscustomobject]@{
 schema='bez.windows.updater-handoff.v1';claim=[pscustomobject]@{oldPid=7;oldCreated=42;generation=1}
 acknowledgment=$ack
}
$unchanged=Get-FreshRoleTimeoutPhase $journal $pointer $pending $old $old
if($unchanged.transactionPhase -cne 'committed' -or -not $unchanged.journalMatchesCurrent -or
   $unchanged.canonicalOwner -cne 'prior' -or -not $unchanged.claimMatchesPrior -or
   -not $unchanged.acknowledgmentObserved -or $unchanged.acknowledgmentMatchesRole){
 throw 'Timeout proof cannot distinguish claim/ack from durable role publication'
}
$new=[pscustomobject]@{pid=8;created=43}
$transition=Get-FreshRoleTimeoutPhase $journal $pointer $pending $old $new
if($transition.canonicalOwner -cne 'changed' -or -not $transition.acknowledgmentMatchesRole){throw 'New canonical role receipt was not distinguished'}
$unknown=Get-FreshRoleTimeoutPhase ([pscustomobject]@{phase='secret';next='private'}) $pointer $null $old $null
if($unknown.transactionPhase -cne 'unrecognized' -or ($unknown|ConvertTo-Json -Compress) -match 'private|secret'){throw 'Untrusted diagnostic fields were exposed'}
