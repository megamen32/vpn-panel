param([Parameter(Mandatory=$true)][string]$Root,[Parameter(Mandatory=$true)][string]$Scratch)
$ErrorActionPreference='Stop'
$helper=Join-Path $Root 'scripts/fixtures/windows-powershell51-environment.ps1'
if(Test-Path -LiteralPath $helper){. $helper}
$work=Join-Path $Scratch ('bez-ps51-environment-'+[Guid]::NewGuid().ToString('N'))
$moduleMarker=Join-Path $work 'foreign-edition-modules'
[void][IO.Directory]::CreateDirectory($moduleMarker)
$names=@('SystemRoot','PSModulePath','BEZ_TEST_PS51_MODULE_MARKER','BEZ_TEST_PS51_ACL_FILE')
$prior=@{};foreach($name in $names){$prior[$name]=[Environment]::GetEnvironmentVariable($name,'Process')}
try {
 $env:BEZ_TEST_PS51_MODULE_MARKER=$moduleMarker
 $env:BEZ_TEST_PS51_ACL_FILE=Join-Path $work 'owned-acl-file'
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
 $target=$env:BEZ_TEST_PS51_ACL_FILE
 # A temporary file inherits its parent's descriptor. Windows may
 # canonicalize inheritance/control flags when reapplying that descriptor.
 # Instead, write a known protected ACL and compare its full access semantics.
 $sidType=[Security.Principal.SecurityIdentifier]
 $owner=[Security.Principal.WindowsIdentity]::GetCurrent().User
 $sids=@($owner.Value,'S-1-5-18','S-1-5-32-544')
 $expected=@{}
 foreach($sid in $sids){$expected[$sid]=$true}
 $fullControl=[Security.AccessControl.FileSystemRights]::FullControl
 $desired=New-Object Security.AccessControl.FileSecurity
 $desired.SetOwner($owner)
 $desired.SetAccessRuleProtection($true,$false)
 foreach($sid in $expected.Keys){
  $principal=[Security.Principal.SecurityIdentifier]::new($sid)
  $desired.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($principal,$fullControl,'None','None','Allow'))
 }
 Set-Acl -LiteralPath $target -AclObject $desired
 $after=Get-Acl -LiteralPath $target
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
  if(-not $process.WaitForExit(20000)){try{$process.Kill($true)}catch{};throw 'PowerShell child timed out'}
  if(-not $out.Wait(5000) -or -not $err.Wait(5000)){throw 'PowerShell child left its output handles open'}
  if($process.ExitCode -ne 0 -or $out.Result.Trim() -cne 'BEZ_PS51_CHILD_OK'){throw ('PowerShell child probe failed: '+$err.Result.Trim())}
 } finally {$process.Dispose()}
 if($env:PSModulePath -cne $foreign){throw 'Parent module path changed during launch'}
 $unrelated=[Diagnostics.ProcessStartInfo]::new();$unrelated.FileName=Join-Path $work 'powershell.exe'
 Set-BezWindowsPowerShell51Environment $unrelated
 if($unrelated.Environment['PSModulePath'] -cne $foreign){throw 'Launcher changed module paths for an unrelated executable'}
 [pscustomobject]@{passed=$true;foreignModulePathNotInherited=$true;parentAndOtherEnvironmentPreserved=$true;nativeWindowsPowerShell51AclChecked=[bool]$IsWindows}|ConvertTo-Json -Compress
} finally {
 foreach($name in $names){[Environment]::SetEnvironmentVariable($name,$prior[$name],'Process')}
 [IO.Directory]::Delete($work,$true)
}
