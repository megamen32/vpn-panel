# Decision logic is pure; process execution is the only I/O in this module.
function Get-BezTlsProbeDecision([string]$Case,$Observation,[string]$Proof){
 if($Observation.timedOut){return 'timeout'}
 if($Case -ceq 'trusted'){
  if($Observation.exitCode -ne 0){return 'unexpected-positive-exit'}
  if($Observation.stdout -cne $Proof){return 'incorrect-proof'}
  return 'accepted-positive'
 }
 if($Case -cnotin @('wrong-hostname','untrusted')){throw 'Unknown TLS probe case'}
 if($Observation.exitCode -ne 60){return 'unexpected-negative-exit'}
 return 'accepted-negative'
}
function Invoke-BezTlsProbeProcess([string]$Program,[string[]]$Arguments,[int]$Seconds){
 $info=[Diagnostics.ProcessStartInfo]::new()
 $info.FileName=$Program
 $info.UseShellExecute=$false
 $info.CreateNoWindow=$true
 $info.RedirectStandardOutput=$true
 $info.RedirectStandardError=$true
 foreach($a in $Arguments){[void]$info.ArgumentList.Add($a)}
 $child=[Diagnostics.Process]::Start($info)
 try {
  $out=$child.StandardOutput.ReadToEndAsync()
  $err=$child.StandardError.ReadToEndAsync()
  $timedOut=-not $child.WaitForExit($Seconds*1000)
  if($timedOut){
   try{$child.Kill($true)}catch [InvalidOperationException] {if(-not $child.HasExited){throw}}
   if(-not $child.WaitForExit(5000)){throw 'TLS probe process did not stop after timeout'}
  }
  if(-not $out.Wait(2000) -or -not $err.Wait(2000)){throw 'TLS probe stdout/stderr did not close'}
  [pscustomobject]@{exitCode=$child.ExitCode;timedOut=$timedOut;stdout=$out.Result.Trim();stderr=$err.Result.Trim()}
 } finally {$child.Dispose()}
}
