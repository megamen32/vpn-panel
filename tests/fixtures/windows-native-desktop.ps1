param([Parameter(Mandatory=$true)][string]$Source)
$ErrorActionPreference='Stop'
$tokens=$null;$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($Source,[ref]$tokens,[ref]$errors)
if($errors.Count){throw $errors[0].Message}
$function=$ast.EndBlock.Statements|Where-Object {$_ -is [Management.Automation.Language.FunctionDefinitionAst] -and $_.Name -ceq 'Test-DesktopProcessIdentity'}
if($null -eq $function){throw 'Desktop ownership predicate is missing'}
. ([scriptblock]::Create($function.Extent.Text))
$expected=@{id=41;startedUtcTicks='638500000000000000';sessionId=1;path='C:\Windows\explorer.exe'}
if(-not (Test-DesktopProcessIdentity $expected $expected)){throw 'The exact owned process must be accepted'}
foreach($field in @('id','startedUtcTicks','sessionId','path')){
 $other=$expected.Clone()
 $other[$field]=switch($field){'id'{42};'startedUtcTicks'{'638500000000000001'};'sessionId'{2};'path'{'C:\Other\explorer.exe'}}
 if(Test-DesktopProcessIdentity $expected $other){throw ('Changed '+$field+' must preserve the process')}
}
$case=$expected.Clone();$case.path='c:\WINDOWS\EXPLORER.exe'
if(-not (Test-DesktopProcessIdentity $expected $case)){throw 'Windows path case must not lose the exact owner'}
$broken=$expected.Clone();$broken.startedUtcTicks='not-a-time'
if(Test-DesktopProcessIdentity $expected $broken){throw 'Malformed identity must not permit termination'}
if(Test-DesktopProcessIdentity $expected $null){throw 'Missing process is not an owned process'}
Write-Output 'desktop identity checks passed'
