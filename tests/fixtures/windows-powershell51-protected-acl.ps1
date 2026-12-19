param([Parameter(Mandatory=$true)][string]$Root,[Parameter(Mandatory=$true)][string]$Scratch)
$ErrorActionPreference='Stop'
function Write-AclPhase([string]$Phase){ Write-Output ("BEZ_PS51_PHASE="+$Phase) }
function Assert-PrivateDacl([string]$Path,[string[]]$Approved,[string]$OriginalOwner) {
 $acl=Get-Acl -LiteralPath $Path
 if(-not $acl.AreAccessRulesProtected){throw 'Private DACL is not protected from inheritance'}
 $owner=$acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
 if($owner -cne $OriginalOwner -or $Approved -cnotcontains $owner){throw 'Private DACL owner changed or is not approved'}
 $rules=@($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]))
 $identities=@($rules | ForEach-Object {$_.IdentityReference.Value} | Sort-Object -Unique)
 if($rules.Count -ne $Approved.Count -or @(Compare-Object $Approved $identities).Count){throw 'Unexpected principal in protected DACL'}
 $inherit=[Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [Security.AccessControl.InheritanceFlags]::ObjectInherit
 foreach($rule in $rules){
  if($rule.IsInherited -or $rule.AccessControlType -ne 'Allow' -or
     $rule.FileSystemRights -ne 'FullControl' -or [int]$rule.InheritanceFlags -ne [int]$inherit -or
     $rule.PropagationFlags -ne 'None'){throw 'Unexpected protected DACL access, rights or inheritance'}
 }
}
Write-AclPhase 'module-import'
Import-Module Microsoft.PowerShell.Security -ErrorAction Stop
$installer=[IO.Path]::Combine($Root,'scripts','desktop','bez-native-install.ps1')
$tokens=$null; $errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($installer,[ref]$tokens,[ref]$errors)
if($errors.Count){throw 'Installer did not parse'}
foreach($name in @('Assert-Regular','Set-PrivateDirectory','Write-Private')){
 $fn=$ast.Find({param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $name},$true)
 if(-not $fn){throw "Missing installer function $name"}
 . ([scriptblock]::Create($fn.Extent.Text))
}
$Utf8=[Text.UTF8Encoding]::new($false)
$secure=[IO.Path]::Combine($Scratch,('donn'+[char]0xE9+'es with spaces'))
[void][IO.Directory]::CreateDirectory($secure)
$current=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$approved=@(@($current,'S-1-5-18','S-1-5-32-544') | Sort-Object -Unique)
$everyone=[Security.Principal.SecurityIdentifier]::new('S-1-1-0')
$foreignAllow=[Security.AccessControl.FileSystemAccessRule]::new($everyone,'ReadAndExecute','ContainerInherit,ObjectInherit','None','Allow')
Write-AclPhase 'seed'
$seed=Get-Acl -LiteralPath $secure
$owner=$seed.GetOwner([Security.Principal.SecurityIdentifier]).Value
$seed.AddAccessRule($foreignAllow)
Set-Acl -LiteralPath $secure -AclObject $seed
Write-AclPhase 'apply'
Set-PrivateDirectory $secure
Write-AclPhase 'readback'
Assert-PrivateDacl $secure $approved $owner
$child=Join-Path $secure 'child.txt'
[IO.File]::WriteAllText($child,'test fixture',$Utf8)
$childRules=@((Get-Acl -LiteralPath $child).GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]))
$childIdentities=@($childRules | ForEach-Object {$_.IdentityReference.Value} | Sort-Object -Unique)
if($childRules.Count -ne $approved.Count -or @(Compare-Object $approved $childIdentities).Count -or
   @($childRules | Where-Object {-not $_.IsInherited -or $_.AccessControlType -ne 'Allow' -or $_.FileSystemRights -ne 'FullControl'}).Count){throw 'Child inherited unexpected DACL rules'}
Write-AclPhase 'negative-widening'
$wider=Get-Acl -LiteralPath $secure
$wider.AddAccessRule($foreignAllow)
Set-Acl -LiteralPath $secure -AclObject $wider
try { Assert-PrivateDacl $secure $approved $owner; throw 'Wider ACL was accepted' }
catch { if($_.Exception.Message -cne 'Unexpected principal in protected DACL'){ throw } }
Set-PrivateDirectory $secure
Assert-PrivateDacl $secure $approved $owner
Write-AclPhase 'negative-write'
function Set-Acl { throw 'Fixture deliberately denies ACL write' }
$blocked=Join-Path (Join-Path $Scratch 'blocked') 'credentials.json'
try {Write-Private $blocked 'synthetic data'; throw 'ACL failure was swallowed'}
catch {if($_.Exception.Message -cne 'Fixture deliberately denies ACL write'){throw}}
if([IO.File]::Exists($blocked)){throw 'Installer wrote private data after ACL write failure'}
Write-AclPhase 'verified'
