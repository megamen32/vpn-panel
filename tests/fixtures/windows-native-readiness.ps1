param([Parameter(Mandatory=$true)][string]$Root)
$Driver=Join-Path $Root 'scripts/fixtures/windows-native-privacy-ab.ps1'
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$tokens=$null;$parseErrors=$null
$ast=[System.Management.Automation.Language.Parser]::ParseFile($Driver,[ref]$tokens,[ref]$parseErrors)
if(@($parseErrors).Count -ne 0){throw 'Product readiness driver has PowerShell parse errors'}
$functions=@($ast.FindAll({param($node)
 $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq 'Get-PrivacyReadinessDecision'
},$true))
if($functions.Count -ne 1){throw 'Exactly one pure readiness decision is required'}
if(@($functions[0].Body.FindAll({param($node)$node -is [System.Management.Automation.Language.CommandAst]},$true)).Count -ne 0){throw 'The decision must not invoke commands or effects'}
# Import only the reviewed pure function, never the driver entry point, child
# launcher, native helpers, fixture observers, or any Windows API declaration.
. ([scriptblock]::Create($functions[0].Extent.Text))

function New-Observation([bool]$Passed){return [pscustomobject]@{gatePassed=$Passed;cleanupPassed=$true;error=$null}}
function New-Report([string]$State,[bool]$Before,[bool]$After){
 return [pscustomobject]@{state=$State;beforeProbe=(New-Observation $Before);afterProbe=(New-Observation $After);nativeChild=$null;nativeTerminal=$null;rawSha256=$null;errors=@()}
}
$cases=[Collections.Generic.List[object]]::new()
function Add-Case([string]$Name,[string]$Mode,$Report,[bool]$Causality,[bool]$Readiness,[bool]$Passed){
 $cases.Add(@{name=$Name;mode=$Mode;report=$Report;causality=$Causality;readiness=$Readiness;passed=$Passed})
}
Add-Case 'prepare_already_ready_without_native_effects' 'Prepare' (New-Report 'already-ready' $true $true) $false $true $true
Add-Case 'apply_already_ready_does_not_prove_causality' 'Apply' (New-Report 'not-reproduced' $true $true) $false $false $false
Add-Case 'prepare_requires_failed_before_and_successful_after_intervention' 'Prepare' (New-Report 'privacy-completed' $false $true) $true $true $true
Add-Case 'apply_keeps_original_proved_transition' 'Apply' (New-Report 'privacy-completed' $false $true) $true $false $true
$r=New-Report 'already-ready' $true $true;$r.beforeProbe.cleanupPassed=$false
Add-Case 'before_cleanup_failure_rejected' 'Prepare' $r $false $false $false
$r=New-Report 'privacy-completed' $false $true;$r.afterProbe.cleanupPassed=$false
Add-Case 'after_cleanup_failure_rejected' 'Prepare' $r $false $false $false
Add-Case 'after_shell_failure_rejected' 'Prepare' (New-Report 'privacy-completed' $false $false) $false $false $false
$r=New-Report 'privacy-completed' $false $true;$r.afterProbe.error=@{reason='fixture identity mismatch'}
Add-Case 'after_identity_error_rejected' 'Prepare' $r $false $false $false
$r=New-Report 'already-ready' $true $true;$r.nativeChild=@{started=$true}
Add-Case 'already_ready_must_not_have_started_native_child' 'Prepare' $r $false $false $false
$r=New-Report 'privacy-completed' $false $true;$r.errors=@(@{phase='after-observation';reason='unknown window'})
Add-Case 'unknown_following_window_rejected_even_when_shell_passes' 'Prepare' $r $false $false $false
Add-Case 'aborted_native_attempt_cannot_pass_from_shell_readback_alone' 'Prepare' (New-Report 'aborted' $false $true) $false $false $false
$r=New-Report 'already-ready' $true $true;$r.afterProbe=$null
Add-Case 'missing_after_receipt_rejected' 'Prepare' $r $false $false $false
$r=New-Report 'already-ready' $true $true;$r.beforeProbe.error=@{reason='child identity failure'}
Add-Case 'before_identity_error_rejected' 'Prepare' $r $false $false $false
$r=New-Report 'already-ready' $true $true;$r.rawSha256='unexpected-native-output'
Add-Case 'already_ready_must_not_have_native_output' 'Prepare' $r $false $false $false
$r=New-Report 'already-ready' $true $true;$r.nativeTerminal=@{event='complete'}
Add-Case 'already_ready_must_not_have_native_terminal' 'Prepare' $r $false $false $false
Add-Case 'unrecognized_state_rejected' 'Prepare' (New-Report 'starting' $true $true) $false $false $false

$results=[Collections.Generic.List[object]]::new()
foreach($case in $cases){
 $decision=Get-PrivacyReadinessDecision -Mode $case.mode -Report $case.report
 $passed=($decision.causalityProved -eq $case.causality -and $decision.readinessPassed -eq $case.readiness -and $decision.passed -eq $case.passed)
 $results.Add(@{name=$case.name;passed=$passed;observed=$decision})
}
$invalidModeRejected=$false
try{[void](Get-PrivacyReadinessDecision -Mode 'Unknown' -Report (New-Report 'already-ready' $true $true))}
catch [System.Management.Automation.ParameterBindingException]{$invalidModeRejected=$true}
$results.Add(@{name='unknown_mode_rejected';passed=$invalidModeRejected})
$failures=@($results|Where-Object {-not $_.passed})
@{schema='bez.windows.readiness.decisions.validation.v1';driverSha256=(Get-FileHash -LiteralPath $Driver -Algorithm SHA256).Hash.ToLowerInvariant();powershell=$PSVersionTable.PSVersion.ToString();parseErrors=@($parseErrors).Count;decisionCases=$results.Count;passed=($failures.Count -eq 0);nativeExecution=$false;uiEffects=$false;releaseAcceptance=$false;results=$results.ToArray()}|ConvertTo-Json -Depth 8
if($failures.Count -ne 0){exit 1}
