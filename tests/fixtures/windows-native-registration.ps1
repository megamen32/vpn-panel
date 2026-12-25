param([Parameter(Mandatory=$true)][string]$Root,[Parameter(Mandatory=$true)][string]$Scratch)
$ErrorActionPreference='Stop'
. (Join-Path $Root 'scripts/test-windows-native-installer.ps1')
Initialize-InstallerCommandLine
$passed=0;$nativeCases=0
$launcherPath=Join-Path ([IO.Path]::GetFullPath($Scratch)) "native [qa] O'Brien 測試/bin/bezvpnw.exe"
function Tokens([string]$Mode='startup'){
 if($Mode -ceq 'startup'){return ,@($launcherPath,'runtime','start')}
 return ,@($launcherPath,$(if($Mode -ceq 'shortcut'){'web'}else{'remove'}))
}
function Reject([string]$Name,[scriptblock]$Change){
 $value=Tokens;$value=& $Change $value
 $rejected=$false;try{[void](Get-InstallerLauncherInvocation $value $launcherPath 'startup')}catch{$rejected=$true}
 if(-not $rejected){throw ('Unsafe registration accepted: '+$Name)}
 $script:passed++
}
$value=Tokens;$invocation=Get-InstallerLauncherInvocation $value $launcherPath 'startup'
if($invocation.arguments.Count -ne 2 -or $invocation.launcher -cne [IO.Path]::GetFullPath($launcherPath)){throw 'Literal Unicode/bracket/quote launcher identity changed'};$passed++
foreach($mode in @('shortcut','removal')){[void](Get-InstallerLauncherInvocation (Tokens $mode) $launcherPath $mode);$passed++}
$raw='"'+$launcherPath+'" runtime start'
if($raw -like ('*'+$launcherPath+'*')){throw 'The fixture must reproduce the preimage wildcard mismatch for bracketed paths'};$passed++
Reject 'wrong program with an expected-path substring' {param($t)$t[0]=$t[0]+'.other';return ,$t}
Reject 'another program in the same directory' {param($t)$t[0]=Join-Path (Split-Path -Parent $t[0]) 'other.exe';return ,$t}
Reject 'relative launcher' {param($t)$t[0]='bin/bezvpnw.exe';return ,$t}
Reject 'missing action' {param($t)return ,@($t[0..1])}
Reject 'extra argument' {param($t)return ,@($t+'--unexpected')}
Reject 'different action' {param($t)$t[2]='stop';return ,$t}
Reject 'different native command' {param($t)$t[1]='web';return ,$t}
Reject 'empty native action' {param($t)$t[2]='';return ,$t}
if($IsWindows){
 foreach($path in @($launcherPath,$launcherPath.Replace('\','/'))){
  [void](Get-InstallerLauncherInvocation (Split-InstallerWindowsCommandLine ('"'+$path+'" runtime start')) $launcherPath 'startup');$nativeCases++
 }
 foreach($command in @('',(' '+$raw),($raw+' extra'),($raw.Replace('"'+$launcherPath+'"',$launcherPath)))){
  $rejected=$false
  try{$tokens=Split-InstallerWindowsCommandLine $command;[void](Get-InstallerLauncherInvocation $tokens $launcherPath 'startup')}catch{$rejected=$true}
  if(-not $rejected){throw 'Native command parser accepted empty/leading/unquoted/extra arguments'};$nativeCases++
 }
}
[pscustomobject]@{schema='bez.windows.registration.validation.v1';passed=$true;decisionCases=$passed;nativeParserCases=$nativeCases;literalSpecialPaths=$true;unexpectedArgumentsRejected=$true;nativeWindowsApiExecuted=[bool]$IsWindows}|ConvertTo-Json -Compress
