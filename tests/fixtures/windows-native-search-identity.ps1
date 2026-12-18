param([Parameter(Mandatory=$true)][string]$Root)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$driver=Join-Path $Root 'scripts/fixtures/windows-native-privacy-ab.ps1'
$tokens=$null;$parseErrors=$null
$ast=[System.Management.Automation.Language.Parser]::ParseFile($driver,[ref]$tokens,[ref]$parseErrors)
if(@($parseErrors).Count -ne 0){throw 'The privacy driver has PowerShell parse errors'}
$functions=@($ast.FindAll({param($node)
 $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq 'Get-PrivacySearchClassification'
},$true))
if($functions.Count -ne 1){throw 'Exactly one pure Search identity classifier is required'}
if(@($functions[0].Body.FindAll({param($node)$node -is [System.Management.Automation.Language.CommandAst]},$true)).Count -ne 0){throw 'The classifier must not invoke commands or effects'}
# Only this pure function is imported. The driver entry point, process-query
# adapter, child launchers, native helpers and Shell observers never execute.
. ([scriptblock]::Create($functions[0].Extent.Text))

function New-SearchContext {
 return [pscustomobject]@{
  station='WinSta0';desktop='Default';inputDesktop='Default';inputDesktopError=0;sessionState=0;sessionStateError=0
  process=[pscustomobject]@{sessionId=5};windowsTruncated=$false
  foreground=[pscustomobject]@{
   handle=123456;className='Windows.UI.Core.CoreWindow';visible=$true;minimized=$false;left=50;top=20;right=850;bottom=680
   process=[pscustomobject]@{id=4321;sessionId=5;imageName='SearchHost.exe';createdLow=123456;createdHigh=30000000;processMachine=0;nativeMachine=43620;integrityRid=4096;openError=0;architectureError=0;tokenError=0}
  }
 }
}
function New-SearchCase {
 $creation=[string](([uint64]30000000 -shl 32) -bor [uint64]123456)
 return [pscustomobject]@{before=(New-SearchContext);after=(New-SearchContext);session=5;query=[pscustomobject]@{
  readOnly=$true;handleClosed=$true;inheritable=$false;accessMask=4096;processId=4321;creationBefore=$creation;creationAfter=$creation
  sessionBefore=5;sessionAfter=5;processMachine=0;nativeMachine=43620;exitCodeBefore=259;exitCodeAfter=259
  foregroundBefore=123456;foregroundAfter=123456;ownerBefore=4321;ownerAfter=4321
  windowsDirectory='C:\Windows';imagePath='C:\Windows\SystemApps\MicrosoftWindows.Client.CBS_cw5n1h2txyewy\SearchHost.exe'
 }}
}
$cases=[Collections.Generic.List[object]]::new()
function Add-SearchCase([string]$Name,[object]$CaseData,[bool]$Candidate,[bool]$Accepted){
 $cases.Add(@{name=$Name;input=$CaseData;candidate=$Candidate;accepted=$Accepted})
}
$c=New-SearchCase;$c.query=$null
Add-SearchCase 'observed_basename_only_requires_attestation' $c $true $false
Add-SearchCase 'held_exact_system_package_identity_accepted' (New-SearchCase) $true $true
$c=New-SearchCase;$c.query.imagePath=$c.query.imagePath.ToLowerInvariant()
Add-SearchCase 'canonical_windows_path_case_is_insensitive' $c $true $true
$c=New-SearchCase;$c.query.windowsDirectory='D:\Windows';$c.query.imagePath='D:\Windows\SystemApps\MicrosoftWindows.Client.CBS_cw5n1h2txyewy\SearchHost.exe'
Add-SearchCase 'actual_windows_directory_is_not_assumed_c_drive' $c $true $true
$c=New-SearchCase;$c.query.imagePath='SearchHost.exe'
Add-SearchCase 'basename_is_not_system_package_identity' $c $true $false
$c=New-SearchCase;$c.query.imagePath='C:\Users\runneradmin\SearchHost.exe'
Add-SearchCase 'same_name_in_user_directory_rejected' $c $true $false
$c=New-SearchCase;$c.query.imagePath='C:\Windows\SystemApps\OtherPackage\SearchHost.exe'
Add-SearchCase 'different_system_package_rejected' $c $true $false
$c=New-SearchCase;$c.before.foreground.process.id=4322
Add-SearchCase 'observed_pid_changed_between_snapshots' $c $false $false
$c=New-SearchCase;$c.before.foreground.process.createdLow=123455
Add-SearchCase 'observed_pid_reuse_rejected_by_creation' $c $false $false
$c=New-SearchCase;$c.before.foreground.handle=123455
Add-SearchCase 'different_observed_window_rejected' $c $false $false
$c=New-SearchCase;$c.after.foreground.process.sessionId=6
Add-SearchCase 'different_observed_session_rejected' $c $false $false
$c=New-SearchCase;$c.after.foreground.process.imageName='CredentialUIBroker.exe'
Add-SearchCase 'security_or_unknown_foreground_rejected' $c $false $false
$c=New-SearchCase;$c.after.foreground.className='#32770'
Add-SearchCase 'same_basename_different_window_class_rejected' $c $false $false
$c=New-SearchCase;$c.after.foreground.visible=$false
Add-SearchCase 'hidden_observed_window_rejected' $c $false $false
$c=New-SearchCase;$c.after.foreground.minimized=$true
Add-SearchCase 'minimized_observed_window_rejected' $c $false $false
$c=New-SearchCase;$c.after.foreground.process.openError=5
Add-SearchCase 'failed_observer_process_query_rejected' $c $false $false
$c=New-SearchCase;$c.after.foreground.process.nativeMachine=34404
Add-SearchCase 'unexpected_observed_architecture_rejected' $c $false $false
$c=New-SearchCase;$c.query.processId=4322
Add-SearchCase 'held_process_does_not_match_observed_pid' $c $true $false
$c=New-SearchCase;$c.query.creationBefore='128849018880123455'
Add-SearchCase 'held_process_creation_mismatch_rejected' $c $true $false
$c=New-SearchCase;$c.query.creationAfter='128849018880123455'
Add-SearchCase 'process_creation_changed_during_query_rejected' $c $true $false
$c=New-SearchCase;$c.query.sessionAfter=6
Add-SearchCase 'held_session_mismatch_rejected' $c $true $false
$c=New-SearchCase;$c.query.foregroundBefore=123455
Add-SearchCase 'foreground_changed_before_query_rejected' $c $true $false
$c=New-SearchCase;$c.query.foregroundAfter=123457
Add-SearchCase 'foreground_changed_during_query_rejected' $c $true $false
$c=New-SearchCase;$c.query.ownerAfter=4322
Add-SearchCase 'window_owner_changed_during_query_rejected' $c $true $false
$c=New-SearchCase;$c.query.exitCodeAfter=0
Add-SearchCase 'process_exited_during_query_rejected' $c $true $false
$c=New-SearchCase;$c.query.accessMask=2097151
Add-SearchCase 'broader_process_access_is_not_admitted' $c $true $false
$c=New-SearchCase;$c.query.handleClosed=$false
Add-SearchCase 'unclosed_query_handle_rejected' $c $true $false
$c=New-SearchCase;$c.query.processMachine=34404
Add-SearchCase 'emulated_process_query_rejected' $c $true $false
$c=New-SearchCase;$c.query.imagePath=$null
Add-SearchCase 'missing_full_image_path_rejected' $c $true $false
$c=New-SearchCase;$c.after.windowsTruncated=$true
Add-SearchCase 'truncated_desktop_observation_rejected' $c $false $false
$c=New-SearchCase;$c.after.inputDesktop='Winlogon'
Add-SearchCase 'secure_or_unknown_input_desktop_rejected' $c $false $false
$c=New-SearchCase;$c.after=$null
Add-SearchCase 'missing_observation_rejected' $c $false $false

$results=[Collections.Generic.List[object]]::new()
foreach($case in $cases){
 $inputCase=$case.input
 $observed=Get-PrivacySearchClassification -Before $inputCase.before -After $inputCase.after -Attestation $inputCase.query -ExpectedSession $inputCase.session
 $results.Add(@{name=$case.name;passed=($observed.candidate -eq $case.candidate -and $observed.accepted -eq $case.accepted);observed=$observed})
}
$failures=@($results|Where-Object {-not $_.passed})
@{schema='bez.windows.search-identity.validation.v1';driverSha256=(Get-FileHash -LiteralPath $driver -Algorithm SHA256).Hash.ToLowerInvariant();powershell=$PSVersionTable.PSVersion.ToString();parseErrors=@($parseErrors).Count;classificationCases=$results.Count;passed=($failures.Count -eq 0);nativeExecution=$false;uiEffects=$false;releaseAcceptance=$false;results=$results.ToArray()}|ConvertTo-Json -Depth 8
if($failures.Count -ne 0){exit 1}
