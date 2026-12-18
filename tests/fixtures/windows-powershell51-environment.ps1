param([Parameter(Mandatory=$true)][string]$Root,[Parameter(Mandatory=$true)][string]$Scratch)
$ErrorActionPreference='Stop'
$helper=Join-Path $Root 'scripts/fixtures/windows-powershell51-environment.ps1'
if(Test-Path -LiteralPath $helper){. $helper}
$work=Join-Path $Scratch ('bez-ps51-environment-'+[Guid]::NewGuid().ToString('N'))
$moduleMarker=Join-Path $work 'foreign-edition-modules'
[void][IO.Directory]::CreateDirectory($moduleMarker)
$names=@('SystemRoot','PSModulePath','BEZ_TEST_PS51_MODULE_MARKER','BEZ_TEST_PS51_ACL_FILE','BEZ_TEST_PS51_PHASE_FILE')
function Get-PowerShellImageMachine([string]$Path){
 if(-not $IsWindows){return 'local-shim'}
 $reader=[IO.BinaryReader]::new([IO.File]::OpenRead($Path))
 try {
  if($reader.ReadUInt16() -ne 0x5a4d){throw 'PowerShell program is not a PE image'}
  $reader.BaseStream.Position=60;$offset=$reader.ReadUInt32()
  $reader.BaseStream.Position=$offset
  if($reader.ReadUInt32() -ne 0x4550){throw 'PowerShell program has no PE header'}
  return '0x{0:x4}' -f $reader.ReadUInt16()
 } finally {$reader.Dispose()}
}
function Test-DirectPowerShellStartup([string]$Image,[string]$Work){
 # On failure only: use a tiny direct -File invocation with the same executable
 # and normalized child environment, independent of the encoded ACL workload.
 $script=Join-Path $Work 'startup-control.ps1'
 [IO.File]::WriteAllText($script,'[Console]::WriteLine($PSVersionTable.PSVersion.Major)')
 $direct=[Diagnostics.ProcessStartInfo]::new();$direct.FileName=$Image;$direct.UseShellExecute=$false
 $direct.RedirectStandardOutput=$true;$direct.RedirectStandardError=$true
 foreach($arg in @('-NoLogo','-NoProfile','-NonInteractive','-File',$script)){[void]$direct.ArgumentList.Add($arg)}
 if(Get-Command Set-BezWindowsPowerShell51Environment -ErrorAction SilentlyContinue){Set-BezWindowsPowerShell51Environment $direct}
 $control=$null
 try {
  $control=[Diagnostics.Process]::Start($direct)
  $out=$control.StandardOutput.ReadToEndAsync();$err=$control.StandardError.ReadToEndAsync()
  if(-not $control.WaitForExit(12000)){try{$control.Kill($true);[void]$control.WaitForExit(5000)}catch{};return 'timeout'}
  if(-not $out.Wait(2000) -or -not $err.Wait(2000)){return 'output-handles-open'}
  $lines=@($out.Result.Trim() -split '\r?\n')
  if($control.ExitCode -eq 0 -and $lines[-1] -eq $(if($IsWindows){'5'}else{[string]$PSVersionTable.PSVersion.Major})){return 'pass'}
  return ('failed-exit-'+$control.ExitCode)
 } catch {return 'could-not-launch'}
 finally {if($control){$control.Dispose()}}
}
$prior=@{};foreach($name in $names){$prior[$name]=[Environment]::GetEnvironmentVariable($name,'Process')}
try {
 $env:BEZ_TEST_PS51_MODULE_MARKER=$moduleMarker
 $env:BEZ_TEST_PS51_ACL_FILE=Join-Path $work 'owned-acl-file'
 [IO.File]::WriteAllText($env:BEZ_TEST_PS51_ACL_FILE,'fixture')
 $env:BEZ_TEST_PS51_PHASE_FILE=Join-Path $work 'child-phases.txt'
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
 $imageMachine=Get-PowerShellImageMachine $ps5
 $hostArch=[Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()
 $env:PSModulePath=$moduleMarker+[IO.Path]::PathSeparator+$prior['PSModulePath']
 $foreign=$env:PSModulePath
 $childScript=@'
$ErrorActionPreference='Stop'
function Write-ChildPhase([string]$Phase){
 [IO.File]::AppendAllText($env:BEZ_TEST_PS51_PHASE_FILE,($Phase+[Environment]::NewLine))
}
Write-ChildPhase 'script-entered'
$marker=$env:BEZ_TEST_PS51_MODULE_MARKER
if(-not $marker -or -not [IO.File]::Exists($env:BEZ_TEST_PS51_ACL_FILE)){throw 'Standard process environment was not preserved'}
if(($env:PSModulePath -split [IO.Path]::PathSeparator) -contains $marker){throw 'Child inherited the foreign PSModulePath'}
Write-ChildPhase 'environment-verified'
if($env:OS -eq 'Windows_NT'){
 if($PSVersionTable.PSVersion.Major -ne 5 -or $PSVersionTable.PSVersion.Minor -ne 1){throw 'Expected real Windows PowerShell 5.1'}
 $target=$env:BEZ_TEST_PS51_ACL_FILE
 # A temporary file inherits its parent's descriptor. Windows may
 # canonicalize inheritance/control flags when reapplying that descriptor.
 # Instead, write a known protected ACL and compare its full access semantics.
 $sidType=[Security.Principal.SecurityIdentifier]
 Write-ChildPhase 'before-owner'
 $owner=[Security.Principal.WindowsIdentity]::GetCurrent().User
 Write-ChildPhase 'owner-loaded'
 $sids=@($owner.Value,'S-1-5-18','S-1-5-32-544')
 $expected=@{}
 foreach($sid in $sids){$expected[$sid]=$true}
 $fullControl=[Security.AccessControl.FileSystemRights]::FullControl
 Write-ChildPhase 'before-explicit-acl'
 $desired=New-Object Security.AccessControl.FileSecurity
 $desired.SetOwner($owner)
 $desired.SetAccessRuleProtection($true,$false)
 foreach($sid in $expected.Keys){
  $principal=[Security.Principal.SecurityIdentifier]::new($sid)
  $desired.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($principal,$fullControl,'None','None','Allow'))
 }
 Write-ChildPhase 'before-set-acl'
 Set-Acl -LiteralPath $target -AclObject $desired
 Write-ChildPhase 'after-set-acl'
 $after=Get-Acl -LiteralPath $target
 Write-ChildPhase 'after-get-acl'
 if($after.GetOwner($sidType).Value -cne $owner.Value){throw 'Native ACL did not preserve the requested owner'}
 if(-not $after.AreAccessRulesProtected -or -not $after.AreAccessRulesCanonical){throw 'Native ACL is not protected and canonical'}
 $rules=@($after.GetAccessRules($true,$true,$sidType))
 if($rules.Count -ne $expected.Count){throw 'Native ACL contains a missing or unexpected access rule'}
 $seen=@{}
 foreach($rule in $rules){
  $sid=$rule.IdentityReference.Value
  if(-not $expected.ContainsKey($sid) -or $seen.ContainsKey($sid) -or $rule.IsInherited -or
     $rule.AccessControlType -ne [Security.AccessControl.AccessControlType]::Allow -or
     $rule.FileSystemRights -ne $fullControl -or
     $rule.InheritanceFlags -ne [Security.AccessControl.InheritanceFlags]::None -or
     $rule.PropagationFlags -ne [Security.AccessControl.PropagationFlags]::None){
   throw 'Native ACL has an unexpected principal, access type, rights, or inheritance'
  }
  $seen[$sid]=$true
 }
}
Write-ChildPhase 'verified'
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
  if(-not $process.WaitForExit(20000)){
   try{$process.Kill($true);[void]$process.WaitForExit(5000)}catch{}
   $phases=if([IO.File]::Exists($env:BEZ_TEST_PS51_PHASE_FILE)){[IO.File]::ReadAllLines($env:BEZ_TEST_PS51_PHASE_FILE) -join ','}else{'none'}
   $direct=Test-DirectPowerShellStartup $ps5 $work
   throw ('PowerShell child timed out after 20s; pid={0}; host={1}; image={2}; phases={3}; directStartup={4}' -f $process.Id,$hostArch,$imageMachine,$phases,$direct)
  }
  if(-not $out.Wait(5000) -or -not $err.Wait(5000)){throw 'PowerShell child left its output handles open'}
  if($process.ExitCode -ne 0 -or $out.Result.Trim() -cne 'BEZ_PS51_CHILD_OK'){throw ('PowerShell child probe failed: '+$err.Result.Trim())}
 } finally {$process.Dispose()}
 if($env:PSModulePath -cne $foreign){throw 'Parent module path changed during launch'}
 $unrelated=[Diagnostics.ProcessStartInfo]::new();$unrelated.FileName=Join-Path $work 'powershell.exe'
 Set-BezWindowsPowerShell51Environment $unrelated
 if($unrelated.Environment['PSModulePath'] -cne $foreign){throw 'Launcher changed module paths for an unrelated executable'}
 [pscustomobject]@{passed=$true;foreignModulePathNotInherited=$true;parentAndOtherEnvironmentPreserved=$true;nativeWindowsPowerShell51AclChecked=[bool]$IsWindows;hostArchitecture=$hostArch;powerShellImageMachine=$imageMachine}|ConvertTo-Json -Compress
} finally {
 foreach($name in $names){[Environment]::SetEnvironmentVariable($name,$prior[$name],'Process')}
 [IO.Directory]::Delete($work,$true)
}
