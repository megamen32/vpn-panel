param([string]$SourceRoot,[string]$Temporary)
$ErrorActionPreference='Stop'
function Assert-True($Value,[string]$Message){if(-not $Value){throw $Message}}
function Import-Function([string]$Path,[string]$Name){
 $tokens=$null;$errors=$null
 $ast=[Management.Automation.Language.Parser]::ParseFile($Path,[ref]$tokens,[ref]$errors)
 Assert-True ($errors.Count -eq 0) ('PowerShell parse failed: '+$Name)
 $found=@($ast.FindAll({param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq $Name},$true))
 Assert-True ($found.Count -eq 1) ('Expected one diagnostic function: '+$Name)
 return [scriptblock]::Create($found[0].Extent.Text)
}
. (Import-Function (Join-Path $SourceRoot 'scripts/desktop/bez-native-install.ps1') 'Protect-NativeDiagnostic')
. (Import-Function (Join-Path $SourceRoot 'scripts/desktop/bez-native-install.ps1') 'Write-NativeCommandDiagnostic')
. (Import-Function (Join-Path $SourceRoot 'scripts/test-windows-native-installer.ps1') 'Copy-NativeInstallerDiagnostics')
. (Import-Function (Join-Path $SourceRoot 'scripts/desktop/bez-setup.ps1.in') 'Write-SetupProgress')
$Utf8=[Text.UTF8Encoding]::new($false)
$AppDir=Join-Path $Temporary 'app'
$ExpectedCommit='a'*40
$ExpectedPlatform='windows-x64'
$Platform=$ExpectedPlatform
$secret='fixture-secret +/%?=tail'
$provision=@{configToken=$secret}
$origin=[Uri]'https://fixture.invalid/'
function Write-Private([string]$Path,[string]$Content){
 [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($Path))
 [IO.File]::WriteAllText($Path,$Content,$Utf8)
}
$message='fixture runtime bootstrap failure: '+$secret+' encoded='+[Uri]::EscapeDataString($secret)+' https://user:password@fixture.invalid/private?token=other Bearer abc.xyz'
$safe=Protect-NativeDiagnostic $message @($secret) 4096
foreach($forbidden in @($secret,[Uri]::EscapeDataString($secret),'user:password','token=other','abc.xyz')){
 Assert-True (-not $safe.Contains($forbidden)) 'Diagnostic leaked credential or URL data'
}
Assert-True ($safe.Contains('fixture runtime bootstrap failure')) 'Diagnostic lost the native failure'
$long=Protect-NativeDiagnostic (('x'*5000)+$secret) @($secret) 4096
Assert-True ($long.Length -le 4096 -and -not $long.Contains($secret)) 'Diagnostic output was not bounded'
Write-NativeCommandDiagnostic @('runtime','bootstrap','private-payload-path') 'started' $null ''
$record=Get-Content -LiteralPath (Join-Path $AppDir 'native-command.json') -Raw|ConvertFrom-Json
Assert-True ($record.phase -ceq 'started' -and $null -eq $record.nativeExitCode -and $record.operation -ceq 'bootstrap') 'Hung command phase was not preserved'
Write-NativeCommandDiagnostic @('runtime','bootstrap','private-payload-path') 'failed' 1 $message
$record=Get-Content -LiteralPath (Join-Path $AppDir 'native-command.json') -Raw|ConvertFrom-Json
Assert-True ($record.phase -ceq 'failed' -and $record.nativeExitCode -eq 1 -and $record.output -ceq $safe) 'Native failure output was discarded'
Assert-True (-not ((Get-Content -LiteralPath (Join-Path $AppDir 'native-command.json') -Raw).Contains('private-payload-path'))) 'Diagnostic stored raw native arguments'
$jobs=Join-Path $AppDir 'runtime-jobs'
[void][IO.Directory]::CreateDirectory($jobs)
[IO.File]::WriteAllText((Join-Path $jobs 'com.bezrabotnyi.bez-web.stderr.log'),$message,$Utf8)
[IO.File]::WriteAllText((Join-Path $AppDir 'native-client.json'),$secret,$Utf8)
Write-SetupProgress 'native-exited' 42 $true $false
$progress=Get-Content -LiteralPath (Join-Path $AppDir 'setup-progress.json') -Raw|ConvertFrom-Json
Assert-True ($progress.phase -ceq 'native-exited' -and $progress.stdoutCompleted -eq $true -and $progress.stderrCompleted -eq $false) 'Child exit must not attest captured pipe EOF'
$install=@{schema='bez.windows.install.v1';version=$secret;sourceCommit=$ExpectedCommit;platform=$ExpectedPlatform;desktopStarted=$true;configurationDownloaded=$true;installedAt=$secret}
Write-Private (Join-Path $AppDir 'native-install.json') ($install|ConvertTo-Json -Compress)
$out=Join-Path $Temporary 'artifacts'
[void][IO.Directory]::CreateDirectory($out)
$collected=@(Copy-NativeInstallerDiagnostics $AppDir $out @($secret))
Assert-True ($collected.Count -eq 4) 'Diagnostic collector omitted native output, pipe stage, install receipt or service stderr'
$copied=Get-Content -LiteralPath (Join-Path $out 'runtime-diagnostics.json') -Raw
foreach($forbidden in @($secret,[Uri]::EscapeDataString($secret),'user:password','token=other','abc.xyz','native-client.json')){
 Assert-True (-not $copied.Contains($forbidden)) 'Artifact diagnostic contains credentials or a non-allowlisted file'
}
Assert-True ($copied.Contains('fixture runtime bootstrap failure')) 'Artifact lost the native error'
$document=$copied|ConvertFrom-Json
$collectedProgress=(@($document.files|Where-Object {$_.name -ceq 'setup-progress.json'})[0].text)|ConvertFrom-Json
Assert-True ($collectedProgress.phase -ceq 'native-exited' -and $collectedProgress.stdoutCompleted -eq $true -and $collectedProgress.stderrCompleted -eq $false) 'Artifact lost the exact incomplete pipe stage'
$original=Get-Content -LiteralPath (Join-Path $AppDir 'setup-progress.json') -Raw
$progress.sourceCommit='b'*40
Write-Private (Join-Path $AppDir 'setup-progress.json') ($progress|ConvertTo-Json -Compress)
$rejected=$false
try{[void](Copy-NativeInstallerDiagnostics $AppDir (Join-Path $Temporary 'stale-stage') @($secret))}catch{$rejected=$true}
Assert-True $rejected 'A stale installer stage must not be attributed to this release'
Write-Private (Join-Path $AppDir 'setup-progress.json') $original
Write-SetupProgress 'native-output-drained' 42 $true $true
$progress=Get-Content -LiteralPath (Join-Path $AppDir 'setup-progress.json') -Raw|ConvertFrom-Json
Assert-True ($progress.phase -ceq 'native-output-drained') 'The single bounded pipe stage was not updated'
[IO.File]::WriteAllText((Join-Path $jobs 'com.bezrabotnyi.bez-web.stdout.log'),('x'*70000)+$secret,$Utf8)
$bounded=Join-Path $Temporary 'bounded'
[void][IO.Directory]::CreateDirectory($bounded)
[void](Copy-NativeInstallerDiagnostics $AppDir $bounded @($secret))
$document=Get-Content -LiteralPath (Join-Path $bounded 'runtime-diagnostics.json') -Raw|ConvertFrom-Json
$large=@($document.files|Where-Object {$_.name -ceq 'runtime-jobs/com.bezrabotnyi.bez-web.stdout.log'})[0]
Assert-True ($large.truncated -eq $true -and $large.text.Length -le 16384) 'Large runtime log was not bounded'
$link=Join-Path $jobs 'com.bezrabotnyi.bez-tray.stderr.log'
[void](New-Item -ItemType SymbolicLink -Path $link -Target (Join-Path $AppDir 'native-client.json'))
$rejected=$false
try{[void](Copy-NativeInstallerDiagnostics $AppDir (Join-Path $Temporary 'rejected') @($secret))}catch{$rejected=$true}
Assert-True $rejected 'Diagnostic collector followed a reparse point'
@{schema='bez.windows.native.diagnostics.acceptance.v1';redacted=$true;bounded=$true;phaseRecorded=$true;pipeStageRecorded=$true;staleStageRejected=$true;nativeFailurePreserved=$true;allowlistOnly=$true;reparseRejected=$true}|ConvertTo-Json -Compress
