param([Parameter(Mandatory=$true)][string]$Root,[Parameter(Mandatory=$true)][string]$Scratch)
$ErrorActionPreference='Stop'
# Provide only the cmdlets used to reach payload validation; Get-FileHash
# must remain unavailable, as in a fresh Windows PowerShell with a foreign PSModulePath.
$PSModuleAutoLoadingPreference='None'
$utility=[IO.Path]::Combine($PSHOME,'Modules','Microsoft.PowerShell.Utility','Microsoft.PowerShell.Utility.psd1')
$management=[IO.Path]::Combine($PSHOME,'Modules','Microsoft.PowerShell.Management','Microsoft.PowerShell.Management.psd1')
Import-Module -Name $utility -Cmdlet ConvertFrom-Json,ConvertTo-Json,Compare-Object,New-Object -ErrorAction Stop
Import-Module -Name $management -Cmdlet Get-Item,Join-Path -ErrorAction Stop
if(Get-Command Get-FileHash -ErrorAction SilentlyContinue){throw 'Installer hash fixture must not expose Get-FileHash'}

$work=[IO.Path]::Combine($Scratch,('bez-artifact-hash-'+[Guid]::NewGuid().ToString('N')))
$payload=[IO.Path]::Combine($work,('payload [literal] '+[char]0x4e16))
$app=[IO.Path]::Combine($work,'never-install')
$provision=[IO.Path]::Combine($work,'invalid-provision.json')
$installer=[IO.Path]::Combine($Root,'scripts','desktop','bez-native-install.ps1')
$commit='1'*40
$platform='windows-x64'
$runtime=[ordered]@{};$engines=[ordered]@{}
$good=[Text.Encoding]::ASCII.GetBytes('abc')
$bad=[Text.Encoding]::ASCII.GetBytes('abd')
# Independent SHA-256 known-answer vector for the three bytes "abc".
$receipt=@{bytes=3;sha256='ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'}
[void][IO.Directory]::CreateDirectory($payload)
function Assert-ArtifactOutcome([string]$Expected) {
 $failure=$null
 try { & $installer -PayloadDir $payload -ProvisionPath $provision -ExpectedCommit $commit -ExpectedVersion '1.4.3' -ExpectedPlatform $platform -AppDir $app -NoDesktop -SkipConfigurationDownload }
 catch {$failure=$_.Exception.Message}
 if($failure -cne $Expected){throw "Installer hash fixture expected '$Expected'; got '$failure'"}
 if([IO.Directory]::Exists($app)){throw 'Installer invoked the bootstrap despite the fixture fence'}
}
try {
 foreach($name in @('bez','bez-tray','bez-native-xray','bez-native-dns')){
  $runtime[$name]=$receipt
  [IO.File]::WriteAllBytes([IO.Path]::Combine($payload,($name+'.exe')),$good)
 }
 foreach($name in @('xray.exe','geoip.dat','geosite.dat')){
  $engines[$name]=$receipt
  [IO.File]::WriteAllBytes([IO.Path]::Combine($payload,$name),$good)
 }
 [IO.File]::WriteAllText([IO.Path]::Combine($payload,'runtime-manifest.json'),(@{schema='bez.runtime.v1';sourceCommit=$commit;version='1.4.3';platform=$platform;artifacts=$runtime}|ConvertTo-Json -Depth 5))
 [IO.File]::WriteAllText([IO.Path]::Combine($payload,'engine-manifest.json'),(@{schema='bez.desktop.engines.v1';platform=$platform;artifacts=$engines}|ConvertTo-Json -Depth 5))
 # The fixed invalid provisioning receipt never lets fixture data trigger installation.
 [IO.File]::WriteAllText($provision,'{}')
 Assert-ArtifactOutcome 'Invalid native provisioning response'
 foreach($name in @('bez.exe','geoip.dat')){
  $path=[IO.Path]::Combine($payload,$name)
  [IO.File]::WriteAllBytes($path,$bad)
  Assert-ArtifactOutcome 'Installer artifact digest mismatch'
  [IO.File]::WriteAllBytes($path,$good)
 }
 '{"passed":true,"hashCmdletAvailable":false,"validPayloadAccepted":true,"sameSizeTamperingRejected":2}'
} finally {[IO.Directory]::Delete($work,$true)}
