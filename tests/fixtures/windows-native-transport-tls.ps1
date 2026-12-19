param([string]$Root=(Join-Path $PSScriptRoot '../..'),[string]$EvidenceRoot)
$ErrorActionPreference='Stop'
$rootPath=(Resolve-Path -LiteralPath $Root).Path
$origin=Join-Path $rootPath 'scripts/fixtures/windows-native-transport-origin.ps1'
if(-not (Test-Path -LiteralPath $origin)){throw 'The transport TLS origin must be directly testable without Xray'}
. (Join-Path $rootPath 'scripts/fixtures/windows-native-transport-probe.ps1')
$base=if($EvidenceRoot){$EvidenceRoot}else{[IO.Path]::GetTempPath()}
$scratch=Join-Path $base ('bez-tls-'+[Guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($scratch)
$ready=Join-Path $scratch 'ready.json';$stop=Join-Path $scratch 'stop'
$info=[Diagnostics.ProcessStartInfo]::new()
$info.FileName=(Get-Process -Id $PID).Path
$info.UseShellExecute=$false
$info.RedirectStandardError=$true
foreach($arg in @('-NoLogo','-NoProfile','-NonInteractive','-File',$origin,'-Ready',$ready,'-Stop',$stop,'-Proof','tls-fixture-proof')){[void]$info.ArgumentList.Add($arg)}
$child=$null;$phase='start-origin';$records=[Collections.Generic.List[object]]::new()
try {
 Write-Host "[TLS origin] $phase"

 $child=[Diagnostics.Process]::Start($info)
 $stderr=$child.StandardError.ReadToEndAsync()
 $deadline=[DateTime]::UtcNow.AddSeconds(12)
 while(-not (Test-Path -LiteralPath $ready)){
  if($child.HasExited){throw "Origin exited: $($stderr.Result)"}
  if([DateTime]::UtcNow -gt $deadline){throw 'Origin did not become ready'}
  Start-Sleep -Milliseconds 50
 }
 $phase='load-origin-identity'
 Write-Host "[TLS origin] $phase"
 $tls=Get-Content -Raw -LiteralPath $ready | ConvertFrom-Json
 $expected=if($IsWindows){'WindowsUserTemporary'}else{'InMemory'}
 if($tls.keyStorage -cne $expected){throw 'TLS origin selected an unexpected private-key storage policy'}
 if($tls.port -lt 1 -or $tls.port -gt 65535){throw 'Invalid TLS origin port'}
 $curl=if($IsWindows){Join-Path $env:SystemRoot 'System32/curl.exe'}else{(Get-Command curl -CommandType Application | Select-Object -First 1).Source}
 $argsBase=@('--disable','--silent','--show-error','--fail','--http1.1','--noproxy','bez-transport.invalid,mismatch.invalid','--max-time','5')
 if($IsWindows){$argsBase+=@('--ssl-no-revoke')}
 $valid='bez-transport.invalid';$invalid='mismatch.invalid'
 $cases=@(
  @{name='trusted';domain=$valid;ca=@('--cacert',$tls.certificate)}
  @{name='wrong-hostname';domain=$invalid;ca=@('--cacert',$tls.certificate)}
  @{name='untrusted';domain=$valid;ca=@()}
 )
 foreach($test in $cases){
  $phase=$test.name
  Write-Host "[TLS origin] $phase"
  $domain=$test.domain
  $arguments=$argsBase+$test.ca+@('--resolve',("${domain}:$($tls.port):127.0.0.1"),("https://${domain}:$($tls.port)/proof"))
  $observed=Invoke-BezTlsProbeProcess $curl $arguments 8
  $decision=Get-BezTlsProbeDecision $phase $observed 'tls-fixture-proof'
  $row=[pscustomobject]@{case=$phase;exitCode=$observed.exitCode;timedOut=$observed.timedOut;decision=$decision;stderr=$observed.stderr;stdout=$observed.stdout}
  $records.Add($row)
  Write-Host ("[TLS origin] "+($row|ConvertTo-Json -Compress))
  if($decision -cnotin @('accepted-positive','accepted-negative')){throw "TLS case ${phase}: $decision (exit $($observed.exitCode)): $($observed.stderr)"}
 }
 $phase='completed'
 [pscustomobject]@{passed=$true;windows=$IsWindows;keyStorage=$tls.keyStorage;negativeCases=2}|ConvertTo-Json -Compress
} catch {
 Write-Host "[TLS origin] failed in ${phase}: $($_.Exception.Message)"
 throw
} finally {
 if($child){
  [IO.File]::WriteAllText($stop,'stop')
  if(-not $child.WaitForExit(6000)){$child.Kill($true);if(-not $child.WaitForExit(5000)){throw 'TLS fixture process did not stop'}}
  if($stderr -and $stderr.Wait(2000) -and $stderr.Result){Write-Host "[TLS origin] server stderr: $($stderr.Result)"}
  $child.Dispose()
 }
 $inner=Join-Path $scratch 'tls-errors.log'
 if($phase -ne 'completed' -and (Test-Path -LiteralPath $inner)){
  Write-Host "[TLS origin] server TLS detail: $(Get-Content -LiteralPath $inner -Raw)"
 }
 [IO.File]::WriteAllText((Join-Path $scratch 'probe-phases.json'),([ordered]@{phase=$phase;cases=$records.ToArray()}|ConvertTo-Json -Depth 6))
 if(-not $EvidenceRoot){[IO.Directory]::Delete($scratch,$true)}
}
