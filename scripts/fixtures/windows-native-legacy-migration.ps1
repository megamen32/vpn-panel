# Test harness only. A veto or invalid typed status invokes no effect.
function Invoke-LegacyUpdaterConsentFixture([bool]$ExplicitConsent,$Status,$Prior,[hashtable]$Effects) {
 if(-not $ExplicitConsent){throw 'Legacy migration fixture needs explicit consent'}
 if($Status.schema -cne 'bez.windows.updater-migration.v1' -or
    $Status.state -cne 'legacy-migration-required' -or
    $Status.requiresOperatorConsent -isnot [bool] -or -not $Status.requiresOperatorConsent -or
    $Status.requiresUpdaterIdle -isnot [bool] -or -not $Status.requiresUpdaterIdle -or
    (@($Status.operatorCommands) -join '|') -cne 'bez runtime stop|bez runtime start'){
  throw 'Legacy migration status was not a verified consent requirement'
 }
 if($Prior.pid -le 0 -or [string]$Prior.created -cnotmatch '^[1-9][0-9]+$'){
  throw 'Legacy updater identity was not verified'
 }
 & $Effects.Stop
 & $Effects.VerifyStopped
 & $Effects.Start
 $fresh=& $Effects.ReadFresh
 if($fresh.pid -le 0 -or $fresh.created -ceq $Prior.created){throw 'Operator start did not establish a fresh updater'}
 & $Effects.Start
 $repeat=& $Effects.ReadFresh
 if($fresh.pid -ne $repeat.pid -or $fresh.created -cne $repeat.created){throw 'Repeat start replaced the current updater'}
 $requestVerified=& $Effects.VerifyNextRequest
 if($requestVerified -isnot [bool] -or -not $requestVerified){throw 'Next authenticated update request was not verified'}
 return [pscustomobject]@{
  schema='bez.windows.updater-fallback-acceptance.v1';explicitConsent=$true
  priorOwnershipVerified=$true;freshUpdaterVerified=$true;repeatStartIdempotent=$true
  authenticatedNextRequestVerified=$true;passed=$true
 }
}

# Reconstruct a bounded allowlisted receipt; never upload the raw updater file.
function Read-RedactedLegacyUpdaterFallbackReceipt([string]$Path) {
 $info=Get-Item -LiteralPath $Path -ErrorAction Stop
 if($info.PSIsContainer -or $info.Length -gt 4096 -or ($info.Attributes -band [IO.FileAttributes]::ReparsePoint)){
  throw 'Unsafe legacy fallback receipt'
 }
 $received=[IO.File]::ReadAllText($Path)|ConvertFrom-Json
 $schema='bez.windows.updater-fallback-acceptance.v1'
 if($received.schema -cne $schema -or $received.passed -isnot [bool]){throw 'Wrong legacy fallback receipt schema'}
 if(-not $received.passed){
  if($received.error -cne 'legacy-fallback-not-verified'){throw 'Unknown fallback failure class'}
  return [ordered]@{schema=$schema;passed=$false;error='legacy-fallback-not-verified'}
 }
 $safe=[ordered]@{schema=$schema;passed=$true}
 foreach($key in @('explicitConsent','priorOwnershipVerified','freshUpdaterVerified','repeatStartIdempotent','authenticatedNextRequestVerified')){
  if($received.$key -isnot [bool] -or -not $received.$key){throw 'Unverified legacy fallback claim'}
  $safe[$key]=$true
 }
 return $safe
}
