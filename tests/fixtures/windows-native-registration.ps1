param([Parameter(Mandatory=$true)][string]$Root,[Parameter(Mandatory=$true)][string]$Scratch)
$ErrorActionPreference='Stop'
. (Join-Path $Root 'scripts/test-windows-native-installer.ps1')
Initialize-InstallerCommandLine
. (Join-Path $Root 'rust/bez-autoheal/crates/bez-agent/src/runtime_cli/windows-shortcut.ps1')
Initialize-BezShellLink
# Bootstrap arrives from the NSIS extraction directory. Legacy PowerShell
# must compile from its own trusted runtime directory instead.
$beforeLocation=(Get-Location).Path
$beforeDirectory=[Environment]::CurrentDirectory
$script:compilerLocationObserved=$false
Invoke-BezShortcutTypeCompilation {
 $script:compilerLocationObserved=([Environment]::CurrentDirectory -ceq $PSHOME) -and ((Get-Location).Path -ceq $PSHOME)
}
if(-not $script:compilerLocationObserved -or [Environment]::CurrentDirectory -cne $beforeDirectory -or
   (Get-Location).Path -cne $beforeLocation){throw 'Shortcut compiler did not isolate and restore its working location'}
$passed=0;$nativeCases=0
# A lossy shortcut is still rejected. Its diagnostic must distinguish
# character replacement from another launcher without returning either path.
$expectedProbe='local Тест data/bin/bez.ps1'
$lossyProbe='local ???? data/bin/bez.ps1'
$probe=Get-InstallerShortcutTextEvidence '' $lossyProbe $expectedProbe
if($probe.launcherMatches -or -not $probe.launcherSameLength -or -not $probe.matchesQuestionMarkReplacement -or
   $probe.observedNonAscii -or -not $probe.expectedNonAscii -or $probe.linkUnicode -ne $null){throw 'Wrong diagnostic for synthetic loss of Unicode'}
$safeProbe=$probe|ConvertTo-Json -Compress
if($safeProbe -match 'local|bez.ps1|Тест'){throw 'Shortcut diagnostic disclosed argument values'}
$shellPath=Join-Path ([IO.Path]::GetFullPath($Scratch)) 'Windows/System32/WindowsPowerShell/v1.0/powershell.exe'
$launcherPath=Join-Path ([IO.Path]::GetFullPath($Scratch)) "native [qa] O'Brien 測試/bin/bez.ps1"
function Tokens([string]$Mode='startup'){
 $value=@($shellPath,'-NoLogo','-NoProfile','-NonInteractive','-WindowStyle','Hidden','-ExecutionPolicy','Bypass','-File',$launcherPath)
 if($Mode -ceq 'startup'){$value+=@('runtime','start')}else{$value+=@('web')}
 return ,$value
}
function Reject([string]$Name,[scriptblock]$Change){
 $value=Tokens;$value=& $Change $value
 $rejected=$false;try{[void](Get-InstallerLauncherInvocation $value $shellPath $launcherPath 'startup')}catch{$rejected=$true}
 if(-not $rejected){throw ('Unsafe registration accepted: '+$Name)}
 $script:passed++
}
$value=Tokens;$invocation=Get-InstallerLauncherInvocation $value $shellPath $launcherPath 'startup'
if($invocation.arguments.Count -ne 11 -or $invocation.arguments[8] -cne $launcherPath){throw 'Literal Unicode/bracket/quote launcher identity changed'};$passed++
[void](Get-InstallerLauncherInvocation (Tokens 'shortcut') $shellPath $launcherPath 'shortcut');$passed++
$raw='"'+$shellPath+'" -NoLogo -NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File "'+$launcherPath+'" runtime start'
if($raw -like ('*'+$launcherPath+'*')){throw 'The fixture must reproduce the preimage wildcard mismatch for bracketed paths'};$passed++
Reject 'wrong executable' {param($t)$t[0]=$t[0]+'.other';return ,$t}
Reject 'wrong script with an expected-path substring' {param($t)$t[9]=$t[9]+'.other';return ,$t}
Reject 'another script in the same directory' {param($t)$t[9]=Join-Path (Split-Path -Parent $t[9]) 'other.ps1';return ,$t}
Reject 'relative executable' {param($t)$t[0]='powershell.exe';return ,$t}
Reject 'relative launcher' {param($t)$t[9]='bin/bez.ps1';return ,$t}
Reject 'command mode instead of file mode' {param($t)$t[8]='-Command';return ,$t}
Reject 'missing fixed option' {param($t)return ,@($t[0..1]+$t[3..11])}
Reject 'extra argument' {param($t)return ,@($t+'--unexpected')}
Reject 'different action' {param($t)$t[11]='stop';return ,$t}
Reject 'different native command' {param($t)$t[10]='web';return ,$t}
Reject 'empty native action' {param($t)$t[11]='';return ,$t}
Reject 'unexpected profile option' {param($t)$t[2]='-NoExit';return ,$t}
Reject 'unquoted embedded command' {param($t)$t[9]+='; Stop-Process';return ,$t}
$shortcutCases=@()
if($IsWindows){
 # Probe exact production Unicode shell-link save/load before the
 # full installer exercise, including the link file name and launch arguments.
 $program=Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::System)) 'WindowsPowerShell\v1.0\powershell.exe'
 $scratchLinks=Join-Path $Scratch ('bez-shortcut-probe-'+[Guid]::NewGuid().ToString('N'))
 [void][IO.Directory]::CreateDirectory($scratchLinks)
 try {
  foreach($label in @('local ascii data','local Тест data')){
   $kind=if($label -match '[^\u0000-\u007f]'){'unicode'}else{'ascii'}
   $work=Join-Path $scratchLinks $label
   $expected=Join-Path $work 'bin\bez.ps1'
   [void][IO.Directory]::CreateDirectory((Split-Path -Parent $expected))
   [IO.File]::WriteAllText($expected,'# Synthetic inert COM roundtrip fixture.')
   $file=Join-Path $work 'Bez.lnk'
   $arg='-NoLogo -NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File "{0}" web' -f $expected
   [BezShellLink]::Save($file,$program,$arg,$work)
   $loaded=[BezShellLink]::Read($file)
   $tokens=Split-InstallerWindowsCommandLine ('"'+$loaded.TargetPath+'" '+$loaded.Arguments)
   $facts=Get-InstallerShortcutTextEvidence $file $tokens[9] $expected
   $facts.reloadedExactly=$loaded.Arguments -ceq $arg
   $facts.kind=$kind
   if(-not $facts.reloadedExactly -or -not $facts.launcherMatches -or
      -not [StringComparer]::OrdinalIgnoreCase.Equals($loaded.WorkingDirectory,$work)){
     throw ("Windows shortcut Unicode round trip lost identity: "+($facts|ConvertTo-Json -Compress))
   }
   [void](Get-InstallerLauncherInvocation $tokens $program $expected 'shortcut')
   $shortcutCases+=[pscustomobject]$facts
  }
 }finally{
  Remove-Item -LiteralPath $scratchLinks -Recurse -Force
 }

 foreach($pair in @(@($shellPath,$launcherPath),@($shellPath.Replace('\','/'),$launcherPath.Replace('\','/')))){
  $command='"'+$pair[0]+'" -NoLogo -NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File "'+$pair[1]+'" runtime start'
  $tokens=Split-InstallerWindowsCommandLine $command
  [void](Get-InstallerLauncherInvocation $tokens $shellPath $launcherPath 'startup');$nativeCases++
 }
 foreach($command in @('',(' '+$raw),($raw+' extra'),($raw.Replace('"'+$launcherPath+'"',$launcherPath)))){
  $rejected=$false
  try{$tokens=Split-InstallerWindowsCommandLine $command;[void](Get-InstallerLauncherInvocation $tokens $shellPath $launcherPath 'startup')}catch{$rejected=$true}
  if(-not $rejected){throw 'Native command parser accepted empty/leading/unquoted/extra arguments'};$nativeCases++
 }
 $shortcut='"'+$shellPath.Replace('\','/')+'" -NoLogo -NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File "'+$launcherPath.Replace('\','/')+'" web'
 [void](Get-InstallerLauncherInvocation (Split-InstallerWindowsCommandLine $shortcut) $shellPath $launcherPath 'shortcut');$nativeCases++
}
[pscustomobject]@{schema='bez.windows.registration.validation.v1';passed=$true;decisionCases=$passed;nativeParserCases=$nativeCases;shortcutRoundTrips=@($shortcutCases);literalSpecialPaths=$true;unexpectedArgumentsRejected=$true;nativeWindowsApiExecuted=[bool]$IsWindows}|ConvertTo-Json -Compress
