param([Parameter(Mandatory=$true)][string]$Source)
$ErrorActionPreference='Stop'
$tokens=$null; $errors=$null
$ast=[System.Management.Automation.Language.Parser]::ParseFile([IO.Path]::GetFullPath($Source),[ref]$tokens,[ref]$errors)
if($errors.Count){throw 'Installer script did not parse'}
foreach($name in @('Assert-Regular','Assert-Artifact')){
 $fn=$ast.Find({param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $name}, $true)
 if(-not $fn){throw "Missing function $name"}
 . ([scriptblock]::Create($fn.Extent.Text))
}
function Get-FileHash { throw 'Fixture deliberately denies Get-FileHash' }
function Expect-Rejected([scriptblock]$Run,[string]$ErrorText) {
 try { & $Run; } catch { if($_.Exception.Message -like "*$ErrorText*"){return} throw }
 throw "Expected rejection: $ErrorText"
}
$root=[IO.Path]::Combine([IO.Path]::GetTempPath(),('bez-artefact-'+[guid]::NewGuid().ToString('N')))
$PayloadDir=[IO.Path]::Combine($root,('donn'+[char]0xE9+'es avec espaces'))
[void][IO.Directory]::CreateDirectory($PayloadDir)
try {
 $path=Join-Path $PayloadDir 'bez.exe'
 [IO.File]::WriteAllBytes($path,[byte[]]@(97,98,99))
 $expected=[pscustomobject]@{bytes=3;sha256='ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'}
 Assert-Artifact 'bez.exe' $expected
 Expect-Rejected { Assert-Artifact 'bez.exe' @{bytes=4;sha256=$expected.sha256} } 'Invalid installer artifact receipt'
 Expect-Rejected { Assert-Artifact 'bez.exe' @{bytes=3;sha256=$expected.sha256.ToUpperInvariant()} } 'Invalid installer artifact receipt'
 [IO.File]::WriteAllBytes($path,[byte[]]@(97,98,100))
 Expect-Rejected { Assert-Artifact 'bez.exe' $expected } 'Installer artifact digest mismatch'
 [void][IO.Directory]::CreateDirectory((Join-Path $PayloadDir 'not-regular.exe'))
 Expect-Rejected { Assert-Artifact 'not-regular.exe' $expected } 'Installer payload must be a regular file'
 if([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT){
  New-Item -ItemType SymbolicLink -Path (Join-Path $PayloadDir 'link.exe') -Target $path | Out-Null
  Expect-Rejected { Assert-Artifact 'link.exe' $expected } 'Installer payload must be a regular file'
 }
 Write-Output 'artifact hash checks passed'
} finally { [IO.Directory]::Delete($root,$true) }
