# Portable contract fixture: no Windows adapter, networking or proxy mutation.
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'test-windows-native-transport.ps1')

function Invoke-RestMethod([uri]$Uri,[int]$TimeoutSec,[switch]$NoProxy) {
 if(-not $NoProxy -or $Uri.Host -cne '127.0.0.1' -or $Uri.Port -ne 28110 -or $TimeoutSec -le 0){
  throw 'Fixture requires bounded direct loopback readback'
 }
 switch -CaseSensitive ($Uri.AbsolutePath) {
  '/api/v1/state' { return $script:canonicalState }
  '/api/status' { return [pscustomobject]@{connection='http';proxyManaged=$true} }
  default { throw 'Unexpected status endpoint' }
 }
}
$script:canonicalState=[pscustomobject]@{connection='global';proxyManaged=$true}
$owned=Get-NativeSystemProxyReadback
if($owned.connectionMode -cne 'global' -or $owned.proxyManaged -ne $true){
 throw 'Ownership must use the canonical global connection, not the legacy http transport'
}
$script:canonicalState=[pscustomobject]@{connection='global';proxyManaged=$false}
$unmanaged=Get-NativeSystemProxyReadback
if($unmanaged.connectionMode -cne 'global' -or $unmanaged.proxyManaged -ne $false){
 throw 'Global mode without independently read-back ownership must remain unverified'
}
$script:canonicalState=[pscustomobject]@{connection='unexpected payload';proxyManaged='true'}
$invalid=Get-NativeSystemProxyReadback
if($invalid.connectionMode -cne 'unknown' -or $invalid.proxyManaged -ne $false){
 throw 'Malformed fields must not become ownership evidence or be included in the artifact'
}
$script:canonicalState=[pscustomobject]@{}
$missing=Get-NativeSystemProxyReadback
if($missing.connectionMode -cne 'unknown' -or $missing.proxyManaged -ne $false){
 throw 'Missing status fields must not become ownership evidence'
}
'Native system proxy readback contract: pass'
$expected='http=127.0.0.1:1234;https=127.0.0.1:1234'
$secret='DEMO-abcdefghijklmnopqrstuvwxyzABCDEFGHIJKL'
$journal=[pscustomobject]@{schema='bez.windows.proxy.v1';applied=[pscustomobject]@{server=$expected;flags=3;autoConfigUrl='';bypass='local'}}
$registry=[pscustomobject]@{server=$secret;enabled=1;autoConfigUrl='';bypass='local'}
$evidence=ConvertTo-NativeWinInetFailureEvidence @{connectionMode='local';proxyManaged=$false;proxyReadbackAvailable=$true;running=$true} $journal $registry $true $true $true $false $expected
if($evidence.connectionIsGlobal -or $evidence.proxyManaged -or -not $evidence.proxyReadbackAvailable -or
   -not $evidence.runtimeRunning -or -not $evidence.journalExists -or -not $evidence.journalMatchesExpected -or
    $evidence.registryMatchesExpected -or $evidence.registryMatchesJournal -or -not $evidence.ownedProcessPresent -or
   -not $evidence.ownedHttpListener -or $evidence.ownedSocksListener -or
   (($evidence|ConvertTo-Json -Compress) -match $secret)){
 throw 'WinINet failure receipt misses predicate evidence or leaks an observed value'
}
'Native WinINet failure evidence contract: pass'
