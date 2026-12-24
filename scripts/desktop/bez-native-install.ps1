param(
 [Parameter(Mandatory=$true)][string]$PayloadDir,
 [Parameter(Mandatory=$true)][string]$ProvisionPath,
 [Parameter(Mandatory=$true)][string]$ExpectedCommit,
 [Parameter(Mandatory=$true)][string]$ExpectedVersion,
 [Parameter(Mandatory=$true)][string]$ExpectedPlatform,
 [string]$AppDir=(Join-Path $env:LOCALAPPDATA 'BezVPN'),
 [switch]$NoDesktop,
 [switch]$SkipConfigurationDownload
)
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
$Utf8=New-Object Text.UTF8Encoding($false)
function Assert-Regular([string]$Path) {
 $item=Get-Item -LiteralPath $Path
 if($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'Installer payload must be a regular file'}
 return $item
}
function Set-PrivateDirectory([string]$Path) {
 [void][IO.Directory]::CreateDirectory($Path)
 if((Get-Item -LiteralPath $Path).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Installer directory must not be a reparse point'}
 $security=New-Object Security.AccessControl.DirectorySecurity
 $security.SetAccessRuleProtection($true,$false)
 foreach($sid in @([Security.Principal.WindowsIdentity]::GetCurrent().User,(New-Object Security.Principal.SecurityIdentifier('S-1-5-18')),(New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')))) {
  $security.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($sid,'FullControl','ContainerInherit,ObjectInherit','None','Allow')))
 }
 # Set-Acl comes from a module that Windows PowerShell cannot load when it is
 # started from PowerShell 7, so the rights are written by .NET itself.
 if($PSVersionTable.PSVersion.Major -lt 6){[IO.Directory]::SetAccessControl($Path,$security)}else{Set-Acl -LiteralPath $Path -AclObject $security}
}
function Write-Private([string]$Path,[string]$Content) {
 $parent=[IO.Path]::GetDirectoryName($Path)
 Set-PrivateDirectory $parent
 if(Test-Path -LiteralPath $Path){[void](Assert-Regular $Path)}
 $temporary=Join-Path $parent ('.install-'+[Guid]::NewGuid().ToString('N'))
 try {
  [IO.File]::WriteAllText($temporary,$Content,$Utf8)
  if([IO.File]::Exists($Path)){[IO.File]::Replace($temporary,$Path,[System.Management.Automation.Language.NullString]::Value)}else{[IO.File]::Move($temporary,$Path)}
 } finally {if([IO.File]::Exists($temporary)){[IO.File]::Delete($temporary)}}
}
function Initialize-Private([string]$Name,[string]$Content) {
 $path=Join-Path $AppDir $Name
 if(-not (Test-Path -LiteralPath $path)){Write-Private $path $Content}
}
# Get-FileHash comes from a module that Windows PowerShell cannot find when it is
# started from PowerShell 7, so the digest is counted by .NET itself.
function Get-Digest([string]$Path) {
 $sha=[Security.Cryptography.SHA256]::Create()
 $stream=[IO.File]::OpenRead($Path)
 try{return [BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-','').ToLowerInvariant()}
 finally{$stream.Dispose();$sha.Dispose()}
}
function Assert-Artifact([string]$Name,$Expected) {
 $path=Join-Path $PayloadDir $Name
 $item=Assert-Regular $path
 if([long]$Expected.bytes -le 0 -or [long]$Expected.bytes -gt 268435456 -or $item.Length -ne [long]$Expected.bytes -or [string]$Expected.sha256 -cnotmatch '^[0-9a-f]{64}$'){throw 'Invalid installer artifact receipt'}
 if((Get-Digest $path) -cne [string]$Expected.sha256){throw 'Installer artifact digest mismatch'}
}
if($ExpectedCommit -cnotmatch '^[0-9a-f]{40}$' -or $ExpectedVersion -cnotmatch '^[0-9]+\.[0-9]+\.[0-9]+$' -or $ExpectedPlatform -cnotmatch '^windows-(x64|arm64)$'){throw 'Invalid installer release identity'}
$PayloadDir=[IO.Path]::GetFullPath($PayloadDir)
$AppDir=[IO.Path]::GetFullPath($AppDir)
if((Get-Item -LiteralPath $PayloadDir).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Installer payload must not be a reparse point'}
$manifestPath=Join-Path $PayloadDir 'runtime-manifest.json'
if((Assert-Regular $manifestPath).Length -gt 16384){throw 'Runtime manifest is too large'}
$manifest=[IO.File]::ReadAllText($manifestPath)|ConvertFrom-Json
$components=@('bez','bez-tray','bez-native-xray','bez-native-dns')
if($manifest.schema -cne 'bez.runtime.v1' -or $manifest.sourceCommit -cne $ExpectedCommit -or $manifest.version -cne $ExpectedVersion -or $manifest.platform -cne $ExpectedPlatform -or @(Compare-Object $components @($manifest.artifacts.PSObject.Properties.Name)).Count -ne 0){throw 'Runtime payload identity mismatch'}
foreach($name in $components){Assert-Artifact ($name+'.exe') $manifest.artifacts.$name}
$enginePath=Join-Path $PayloadDir 'engine-manifest.json'
if((Assert-Regular $enginePath).Length -gt 16384){throw 'Engine manifest is too large'}
$engines=[IO.File]::ReadAllText($enginePath)|ConvertFrom-Json
$engineFiles=@('xray.exe','geoip.dat','geosite.dat','sing-box.exe')
if($engines.schema -cne 'bez.desktop.engines.v1' -or $engines.platform -cne $ExpectedPlatform -or @(Compare-Object $engineFiles @($engines.artifacts.PSObject.Properties.Name)).Count -ne 0){throw 'Invalid engine payload manifest'}
foreach($name in $engineFiles){Assert-Artifact $name $engines.artifacts.$name}
if((Assert-Regular $ProvisionPath).Length -gt 16384){throw 'Provisioning response is too large'}
$provision=[IO.File]::ReadAllText($ProvisionPath)|ConvertFrom-Json
if($provision.schema -cne 'bez.native.provision.v1' -or [string]$provision.configToken -cnotmatch '^[A-Za-z0-9._~-]{1,2048}$' -or [version]$provision.version -lt [version]$ExpectedVersion){throw 'Invalid native provisioning response'}
$origin=[Uri]([string]$provision.baseUrl)
if($origin.Scheme -cne 'https' -or $origin.UserInfo -or $origin.Query -or $origin.Fragment -or $origin.AbsolutePath -cne '/'){throw 'Native provisioning requires an HTTPS origin'}
Set-PrivateDirectory $AppDir
Set-PrivateDirectory (Join-Path $AppDir 'bin')
$env:BEZ_DESKTOP_STATE_DIR=$AppDir
$env:BEZ_HOME=$AppDir
$env:BEZ_RUNTIME_ROOT=Join-Path $AppDir 'runtime'
$env:BEZ_XRAY_CONFIG=Join-Path $AppDir 'config.json'
$Executable=Join-Path $PayloadDir 'bez.exe'
function Protect-NativeDiagnostic([string]$Text,[string[]]$Secrets,[int]$Limit=4096) {
 $safe=[string]$Text
 foreach($secret in @($Secrets|Where-Object {$_}|Sort-Object -Property Length -Descending)){
  $safe=$safe.Replace($secret,'[redacted]').Replace([Uri]::EscapeDataString($secret),'[redacted]')
 }
 $safe=[regex]::Replace($safe,'(?i)\b(?:https?|socks5?)://[^\s''"<>]+','[redacted url]')
 $safe=[regex]::Replace($safe,'(?i)\b(?:bearer|basic)\s+[^\s''"<>]+','[redacted authorization]')
 $safe=[regex]::Replace($safe,'(?i)\b(?:password|passwd|configToken|access_token|refresh_token|secret|uuid)\s*[:=]\s*["'']?[^,\s"''}]+','[redacted credential]')
 $safe=[regex]::Replace($safe,'[\x00-\x08\x0b\x0c\x0e-\x1f]','?')
 if($safe.Length -gt $Limit){$safe=$safe.Substring(0,$Limit)}
 return $safe.Trim()
}
function Write-NativeCommandDiagnostic([string[]]$Arguments,[string]$Phase,$Code,[string]$Output) {
 # Keep the UI generic. Private, bounded diagnostics identify the operation that
 # failed or remained running, without recording arguments or provisioning data.
 try {
  if(-not $Arguments.Count -or @('runtime','profile','policy-sync','auto-update') -cnotcontains $Arguments[0]){return}
  $operation=''
  if($Arguments.Count -gt 1 -and @('verify','identity','bootstrap','smart','all','on') -ccontains $Arguments[1]){$operation=$Arguments[1]}
  $record=[ordered]@{schema='bez.windows.native.command.v1';sourceCommit=$ExpectedCommit;platform=$ExpectedPlatform;command=$Arguments[0];operation=$operation;phase=$Phase;nativeExitCode=$Code;observedAt=[DateTime]::UtcNow.ToString('o');output=(Protect-NativeDiagnostic $Output @([string]$provision.configToken) 4096)}
  Write-Private (Join-Path $AppDir 'native-command.json') ($record|ConvertTo-Json -Compress)
 } catch {}
}
function Invoke-Bez([string[]]$Arguments) {
 $previous=$ErrorActionPreference
 $ErrorActionPreference='Continue'
 Write-NativeCommandDiagnostic $Arguments 'started' $null ''
 try {$output=(& $Executable @Arguments 2>&1|Out-String);$code=$LASTEXITCODE} finally {$ErrorActionPreference=$previous}
 $phase=if($code -eq 0){'completed'}else{'failed'}
 Write-NativeCommandDiagnostic $Arguments $phase $code $(if($code -eq 0){''}else{$output})
 if($code -ne 0){throw ('Native installation step failed: '+$Arguments[0]+' (exit '+$code+')')}
 return $output
}
[void](Invoke-Bez @('runtime','verify',$PayloadDir))
$identity=(Invoke-Bez @('runtime','identity','--json'))|ConvertFrom-Json
if($identity.sourceCommit -cne $ExpectedCommit -or $identity.version -cne $ExpectedVersion -or $identity.platform -cne $ExpectedPlatform){throw 'Executable identity differs from package receipt'}
$current=(Invoke-Bez @('runtime','verify'))|ConvertFrom-Json
if($current -and [version]$current.version -gt [version]$ExpectedVersion){throw 'A newer native runtime is already installed'}
# The engine has its own package ownership. Repair preserves an existing engine;
# the shared native updater changes only the four verified Rust components.
foreach($name in $engineFiles) {
 $destination=Join-Path (Join-Path $AppDir 'bin') $name
 if(-not (Test-Path -LiteralPath $destination)){Copy-Item -LiteralPath (Join-Path $PayloadDir $name) -Destination $destination}
 else {[void](Assert-Regular $destination)}
}
Initialize-Private 'state' "mode=smart`n"
Initialize-Private 'endpoint' "auto-balanced`n"
Initialize-Private 'proxy-mode' "mode=http`n"
Initialize-Private 'ports' "socks=10808`nhttp=10809`n"
$clientPath=Join-Path $AppDir 'native-client.json'
$priorClient=if([IO.File]::Exists($clientPath)){[IO.File]::ReadAllText($clientPath)}else{$null}
try {
 Write-Private $clientPath (@{schema='bez.native.client.v1';baseUrl=$origin.GetLeftPart([UriPartial]::Authority);configToken=[string]$provision.configToken;version=$ExpectedVersion}|ConvertTo-Json -Compress)
 $freshConfiguration=-not [IO.File]::Exists((Join-Path $AppDir 'config-base.json')) -or -not [IO.File]::Exists((Join-Path $AppDir 'config.json'))
 if($freshConfiguration -and -not $SkipConfigurationDownload) {
  $priorState=[IO.File]::ReadAllText((Join-Path $AppDir 'state'))
  $profile=if($priorState -match '(?m)^mode=all$'){'all'}else{'smart'}
  try {
   [void](Invoke-Bez @('profile',$profile))
   [void](Invoke-Bez @('policy-sync'))
  } finally {Write-Private (Join-Path $AppDir 'state') $priorState}
 }
 $arguments=@('runtime','bootstrap',$PayloadDir)
 if($NoDesktop){$arguments+= '--no-desktop'}
 [void](Invoke-Bez $arguments)
 if(-not $NoDesktop){[void](Invoke-Bez @('auto-update','on'))}
 Write-Private (Join-Path $AppDir 'native-install.json') (@{schema='bez.windows.install.v1';version=$ExpectedVersion;sourceCommit=$ExpectedCommit;platform=$ExpectedPlatform;desktopStarted=(-not $NoDesktop);configurationDownloaded=($freshConfiguration -and -not $SkipConfigurationDownload);installedAt=[DateTime]::UtcNow.ToString('o')}|ConvertTo-Json -Compress)
 Write-Output 'Bez native client installed.'
} catch {
 if($null -ne $priorClient){Write-Private $clientPath $priorClient}elseif([IO.File]::Exists($clientPath)){[IO.File]::Delete($clientPath)}
 throw
} finally {$provision=$null;$priorClient=$null}
