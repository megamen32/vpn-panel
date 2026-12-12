param([string]$Source,[string]$Root)
$ErrorActionPreference='Stop'
# Load this runtime's utility cmdlets before disabling all module autoload.
# The extractor must work without Microsoft.PowerShell.Archive discovery.
Import-Module ([IO.Path]::Combine($PSHOME,'Modules','Microsoft.PowerShell.Utility','Microsoft.PowerShell.Utility.psd1')) -ErrorAction Stop
Add-Type -AssemblyName System.IO.Compression.FileSystem
Remove-Module Microsoft.PowerShell.Archive -Force -ErrorAction SilentlyContinue
$PSModuleAutoLoadingPreference='None'
if(Get-Command Expand-Archive -ErrorAction SilentlyContinue){throw 'Archive fixture could not isolate module discovery'}

function Assert-Archive([bool]$Condition,[string]$Message){if(-not $Condition){throw $Message}}
function Write-Zip([string]$Path,[Collections.IDictionary]$Entries){
 $archive=[IO.Compression.ZipFile]::Open($Path,[IO.Compression.ZipArchiveMode]::Create)
 try{
  foreach($name in $Entries.Keys){
   $stream=$archive.CreateEntry([string]$name).Open()
   try{$bytes=[byte[]]$Entries[$name];$stream.Write($bytes,0,$bytes.Length)}finally{$stream.Dispose()}
  }
 }finally{$archive.Dispose()}
}
function Assert-Rejected([string]$Archive,[string]$Destination){
 $rejected=$false
 try{& $Source $Archive $Destination}catch{$rejected=$true}
 Assert-Archive $rejected 'Archive extraction unexpectedly accepted an invalid or conflicting payload'
}

$zip=[IO.Path]::Combine($Root,'engine [literal] space.zip')
$destination=[IO.Path]::Combine($Root,'fresh [literal] space')
[void][IO.Directory]::CreateDirectory($destination)
$name='nested/[literal]-'+[char]0x4e16+[char]0x754c+'.dat'
$binary=[byte[]](0,1,2,127,128,254,255)
$unicode=[Text.Encoding]::UTF8.GetBytes(('fixture '+[char]0x4e16+[char]0x754c))
Write-Zip $zip ([ordered]@{'xray.exe'=$binary;$name=$unicode})
& $Source $zip $destination
Assert-Archive ([Convert]::ToBase64String([IO.File]::ReadAllBytes([IO.Path]::Combine($destination,'xray.exe'))) -ceq [Convert]::ToBase64String($binary)) 'ZIP extraction changed binary bytes'
Assert-Archive ([Convert]::ToBase64String([IO.File]::ReadAllBytes([IO.Path]::Combine($destination,$name))) -ceq [Convert]::ToBase64String($unicode)) 'ZIP extraction changed a nested Unicode entry'

$existing=[IO.Path]::Combine($destination,'xray.exe')
$preserved=[Text.Encoding]::UTF8.GetBytes('preserve existing file')
[IO.File]::WriteAllBytes($existing,$preserved)
Assert-Rejected $zip $destination
Assert-Archive ([Convert]::ToBase64String([IO.File]::ReadAllBytes($existing)) -ceq [Convert]::ToBase64String($preserved)) 'ZIP extraction overwrote an existing file'

$invalid=[IO.Path]::Combine($Root,'invalid.zip')
[IO.File]::WriteAllText($invalid,'not a ZIP archive')
Assert-Rejected $invalid ([IO.Path]::Combine($Root,'invalid-output'))

$outside=[IO.Path]::Combine($Root,'outside.txt')
$traversal=[IO.Path]::Combine($Root,'traversal.zip')
Write-Zip $traversal ([ordered]@{'../outside.txt'=[byte[]](65,66,67)})
Assert-Rejected $traversal ([IO.Path]::Combine($Root,'traversal-output'))
Assert-Archive (-not [IO.File]::Exists($outside)) 'ZIP extraction escaped its destination'

[ordered]@{schema='bez.windows.archive.extraction.v1';powerShellVersion=$PSVersionTable.PSVersion.ToString();powerShellEdition=$PSVersionTable.PSEdition;moduleAutoloadDisabled=$true;binaryBytesPreserved=$true;nestedUnicodeBytesPreserved=$true;literalPathsPassed=$true;overwriteRejected=$true;corruptArchiveRejected=$true;traversalRejected=$true}|ConvertTo-Json -Compress
