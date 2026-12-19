$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot '../../scripts/fixtures/windows-native-transport-probe.ps1')
function Assert-Equal($Actual,$Expected,[string]$Label){if($Actual -cne $Expected){throw "$Label expected '$Expected', got '$Actual'"}}
$pwsh=(Get-Process -Id $PID).Path
$global:LASTEXITCODE=17
$r=Invoke-BezTlsProbeProcess $pwsh @('-NoProfile','-NonInteractive','-Command','[Console]::Write("partial"); [Console]::Error.Write("invalid certificate"); exit 60') 10
Assert-Equal $r.exitCode 60 'Negative process exit'
Assert-Equal $r.stdout 'partial' 'Captured stdout'
Assert-Equal $r.stderr 'invalid certificate' 'Captured stderr'
Assert-Equal $global:LASTEXITCODE 17 'Parent exit unchanged'
Assert-Equal (Get-BezTlsProbeDecision 'wrong-hostname' $r 'proof') 'accepted-negative' 'Expected reject'
$r.exitCode=35
Assert-Equal (Get-BezTlsProbeDecision 'wrong-hostname' $r 'proof') 'unexpected-negative-exit' 'Handshake failure is not a certificate check pass'
$r.exitCode=0;$r.stdout='proof'
Assert-Equal (Get-BezTlsProbeDecision 'trusted' $r 'proof') 'accepted-positive' 'Expected proof'
Assert-Equal (Get-BezTlsProbeDecision 'untrusted' $r 'proof') 'unexpected-negative-exit' 'Unsigned trust not accepted'
$r.stdout='not-the-proof'
Assert-Equal (Get-BezTlsProbeDecision 'trusted' $r 'proof') 'incorrect-proof' 'Wrong origin not accepted'
Write-Output 'TLS probe diagnostics contract passed'
