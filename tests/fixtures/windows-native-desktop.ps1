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
$function=$ast.EndBlock.Statements|Where-Object {$_ -is [Management.Automation.Language.FunctionDefinitionAst] -and $_.Name -ceq 'Test-NotificationProbe'}
if($null -eq $function){throw 'Notification probe admission is missing'}
. ([scriptblock]::Create($function.Extent.Text))
$context=@{processId=7;sessionId=2;shellProcessId=9;station='WinSta0';desktop='Default';userInteractive=$true}
$probe=@{schema='bez.windows.notification.probe.v1';sourceCommit=('a'*40);runId='12';runAttempt='1';probe=@{before=$context.Clone();after=$context.Clone();windowProcessId=7;windowCreated=$true;windowDestroyed=$true;classUnregistered=$true;addAccepted=$true;modifyAccepted=$true;deleteAccepted=$true;rectHresult=0;removedRectHresult=-1}}
if(-not (Test-NotificationProbe $probe $context ('a'*40) '12' '1')){throw 'The exact real-operation observation must pass'}
foreach($name in @('windowCreated','windowDestroyed','classUnregistered','addAccepted','modifyAccepted','deleteAccepted')){
 $probe.probe[$name]=$false
 if(Test-NotificationProbe $probe $context ('a'*40) '12' '1'){throw ('Failed '+$name+' cannot pass')}
 $probe.probe[$name]=$true
}
foreach($name in @('sessionId','shellProcessId','station','desktop')){
 $original=$probe.probe.after[$name];$probe.probe.after[$name]='changed'
 if(Test-NotificationProbe $probe $context ('a'*40) '12' '1'){throw ('Changed '+$name+' cannot pass')}
 $probe.probe.after[$name]=$original
}
$probe.probe.rectHresult=-1
if(Test-NotificationProbe $probe $context ('a'*40) '12' '1'){throw 'Missing real icon rectangle cannot pass'}
$probe.probe.rectHresult=0;$probe.probe.removedRectHresult=0
if(Test-NotificationProbe $probe $context ('a'*40) '12' '1'){throw 'A surviving owned icon cannot pass cleanup'}
$probe.probe.removedRectHresult=-1
if(Test-NotificationProbe $probe $context ('b'*40) '12' '1'){throw 'A stale source receipt cannot pass'}
$probe.probe.rectHresult=$false
if(Test-NotificationProbe $probe $context ('a'*40) '12' '1'){throw 'A boolean cannot attest the real HRESULT'}
$probe.probe.Remove('rectHresult')
if(Test-NotificationProbe $probe $context ('a'*40) '12' '1'){throw 'An absent API observation cannot pass'}
$native=Join-Path (Split-Path -Parent $Source) 'windows-native-notification.ps1'
$nativeAst=[Management.Automation.Language.Parser]::ParseFile($native,[ref]$tokens,[ref]$errors)
if($errors.Count){throw $errors[0].Message}
$function=$nativeAst.EndBlock.Statements|Where-Object {$_ -is [Management.Automation.Language.FunctionDefinitionAst] -and $_.Name -ceq 'Initialize-NotificationProbeType'}
if($null -eq $function){throw 'Native notification probe type is missing'}
. ([scriptblock]::Create($function.Extent.Text))
Initialize-NotificationProbeType
if([IntPtr]::Size -eq 8 -and ([BezNativeNotificationProbe]::Layout() -join ',') -cne '976,40,72'){throw 'Native notification ABI layout differs from the 64-bit SDK'}
Write-Output 'desktop identity checks passed'
