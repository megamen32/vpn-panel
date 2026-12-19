param([Parameter(Mandatory=$true)][string]$Root,[Parameter(Mandatory=$true)][string]$Scratch)
$ErrorActionPreference='Stop'
$helper=Join-Path $Root 'scripts/fixtures/windows-powershell51-environment.ps1'
if(Test-Path -LiteralPath $helper){. $helper}
$work=Join-Path $Scratch ('bez-ps51-environment-'+[Guid]::NewGuid().ToString('N'))
$moduleMarker=Join-Path $work 'foreign-edition-modules'
[void][IO.Directory]::CreateDirectory($moduleMarker)
$names=@('SystemRoot','PSModulePath','BEZ_TEST_PS51_MODULE_MARKER','BEZ_TEST_PS51_ACL_FILE',
 'BEZ_TEST_PS51_ROOT','BEZ_TEST_PS51_SCRATCH','BEZ_TEST_PS51_ACL_SCRIPT')
$canCleanup=$true
function Last-ChildPhase([string]$Output){
 $phases=@($Output -split '\r?\n' | Where-Object {$_ -cmatch '^BEZ_PS51_PHASE=(engine|module-import|seed|apply|readback|negative-widening|negative-write|verified)$'})
 if($phases.Count){return ($phases[-1] -replace '^BEZ_PS51_PHASE=','')}
 return 'not-started'
}
$prior=@{};foreach($name in $names){$prior[$name]=[Environment]::GetEnvironmentVariable($name,'Process')}
try {
 $env:BEZ_TEST_PS51_MODULE_MARKER=$moduleMarker
 $env:BEZ_TEST_PS51_ACL_FILE=Join-Path $work 'owned-acl-file'
 $env:BEZ_TEST_PS51_ROOT=[IO.Path]::GetFullPath($Root)
 $env:BEZ_TEST_PS51_SCRATCH=[IO.Path]::GetFullPath($work)
 $env:BEZ_TEST_PS51_ACL_SCRIPT=Join-Path $PSScriptRoot 'windows-powershell51-protected-acl.ps1'
 [IO.File]::WriteAllText($env:BEZ_TEST_PS51_ACL_FILE,'fixture')
 if(-not $IsWindows){
  # Local portability check uses a real child pwsh with the same environment
  # plumbing. Native CI below executes Windows PowerShell 5 and Set-Acl.
  $env:SystemRoot=Join-Path $work 'system-root'
 }
 $ps5=[IO.Path]::Combine($env:SystemRoot,'System32','WindowsPowerShell','v1.0','powershell.exe')
 if(-not $IsWindows){
  [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($ps5))
  [IO.File]::WriteAllText($ps5,('#!/bin/sh'+[char]10+'exec "'+(Get-Process -Id $PID).Path+'" "$@"'+[char]10))
  & chmod +x $ps5
  if($LASTEXITCODE -ne 0){throw 'Could not prepare local child process'}
 }
 $env:PSModulePath=$moduleMarker+[IO.Path]::PathSeparator+$prior['PSModulePath']
 $foreign=$env:PSModulePath
 $childScript=@'
$ErrorActionPreference='Stop'
$marker=$env:BEZ_TEST_PS51_MODULE_MARKER
if(-not $marker -or -not [IO.File]::Exists($env:BEZ_TEST_PS51_ACL_FILE)){throw 'Standard process environment was not preserved'}
if(($env:PSModulePath -split [IO.Path]::PathSeparator) -contains $marker){throw 'Child inherited the foreign PSModulePath'}
if($env:OS -eq 'Windows_NT'){
 if($PSVersionTable.PSVersion.Major -ne 5 -or $PSVersionTable.PSVersion.Minor -ne 1){throw 'Expected real Windows PowerShell 5.1'}
 'BEZ_PS51_PHASE=engine'
 & $env:BEZ_TEST_PS51_ACL_SCRIPT -Root $env:BEZ_TEST_PS51_ROOT -Scratch $env:BEZ_TEST_PS51_SCRATCH
}
'BEZ_PS51_CHILD_OK'
'@
 $start=[Diagnostics.ProcessStartInfo]::new()
 $start.FileName=$ps5;$start.UseShellExecute=$false
 $start.RedirectStandardOutput=$true;$start.RedirectStandardError=$true
 foreach($arg in @('-NoLogo','-NoProfile','-NonInteractive','-EncodedCommand',[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($childScript)))){[void]$start.ArgumentList.Add($arg)}
 if(Get-Command Set-BezWindowsPowerShell51Environment -ErrorAction SilentlyContinue){Set-BezWindowsPowerShell51Environment $start}
 if($env:PSModulePath -cne $foreign){throw 'Launcher changed parent PSModulePath'}
 $process=[Diagnostics.Process]::Start($start)
 try {
  $out=$process.StandardOutput.ReadToEndAsync();$err=$process.StandardError.ReadToEndAsync()
  if(-not $process.WaitForExit(60000)){
   try{$process.Kill($true)}catch{if(-not $process.HasExited){$canCleanup=$false}}
   if(-not $process.WaitForExit(5000)){$canCleanup=$false;throw 'PowerShell child timed out and termination was not confirmed'}
   $phase=if($out.Wait(5000)){Last-ChildPhase $out.Result}else{'output-unavailable'}
   $errorBytes=if($err.Wait(5000)){[Text.Encoding]::UTF8.GetByteCount($err.Result)}else{-1}
   throw ('PowerShell child timed out; termination confirmed; last phase '+$phase+'; stderr bytes '+$errorBytes)
  }
  if(-not $out.Wait(5000) -or -not $err.Wait(5000)){throw 'PowerShell child left its output handles open'}
  $phase=Last-ChildPhase $out.Result
  $sentinel=@($out.Result -split '\r?\n' | Where-Object {$_ -ceq 'BEZ_PS51_CHILD_OK'})
  if($process.ExitCode -ne 0 -or $sentinel.Count -ne 1 -or ($IsWindows -and $phase -cne 'verified')){
   $description=$err.Result.Trim(); if($description.Length -gt 1400){$description=$description.Substring(0,1400)}
   throw ('PowerShell child probe failed at '+$phase+': '+$description)
  }
 } finally {$process.Dispose()}
 if($env:PSModulePath -cne $foreign){throw 'Parent module path changed during launch'}
 $unrelated=[Diagnostics.ProcessStartInfo]::new();$unrelated.FileName=Join-Path $work 'powershell.exe'
 Set-BezWindowsPowerShell51Environment $unrelated
 if($unrelated.Environment['PSModulePath'] -cne $foreign){throw 'Launcher changed module paths for an unrelated executable'}
 [pscustomobject]@{passed=$true;foreignModulePathNotInherited=$true;parentAndOtherEnvironmentPreserved=$true;nativeWindowsPowerShell51AclChecked=[bool]$IsWindows}|ConvertTo-Json -Compress
} finally {
 foreach($name in $names){[Environment]::SetEnvironmentVariable($name,$prior[$name],'Process')}
 if($canCleanup){[IO.Directory]::Delete($work,$true)}
}
