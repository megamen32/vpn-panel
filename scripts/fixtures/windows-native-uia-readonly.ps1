param([Parameter(Mandatory=$true)][ValidateSet('Build','Observe')][string]$Action)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest

if(-not $IsWindows -or $PSVersionTable.PSVersion.Major -lt 7 -or $env:GITHUB_ACTIONS -cne 'true' -or
   $env:RUNNER_ENVIRONMENT -cne 'github-hosted' -or $env:GITHUB_REPOSITORY -cne 'megamen32/vpn-panel'){
 throw 'Restricted to the disposable public GitHub-hosted Windows runner'
}
if($env:GITHUB_SHA -cnotmatch '^[0-9a-f]{40}$' -or $env:GITHUB_RUN_ID -cnotmatch '^[0-9]+$' -or $env:GITHUB_RUN_ATTEMPT -cnotmatch '^[0-9]+$'){
 throw 'Exact diagnostic source and run identity are required'
}
$directory=Join-Path $env:RUNNER_TEMP 'bez-native-uia-readonly'
$source=Join-Path $PSScriptRoot 'windows-native-uia-readonly.cpp'
$binary=Join-Path $directory 'native-uia-readonly.exe'
$observer=Join-Path $PSScriptRoot 'windows-shell-diagnostic.ps1'
$observerSha='ed1aa1d4d9d26fa2aa31b44de331727d55c4aa4d7b353917b53b96cf249033d9'
if((Get-FileHash -LiteralPath $observer -Algorithm SHA256).Hash.ToLowerInvariant() -cne $observerSha){throw 'Frozen Shell diagnostic changed'}
function Write-NewReceipt([string]$Name,[object]$Value){
 $bytes=[Text.UTF8Encoding]::new($false).GetBytes(($Value|ConvertTo-Json -Depth 20))
 if($bytes.Length -gt 131072){throw 'Receipt exceeds the fixed size bound'}
 $stream=[IO.File]::Open((Join-Path $directory $Name),[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
 try{$stream.Write($bytes,0,$bytes.Length);$stream.Flush($true)}finally{$stream.Dispose()}
}
function Get-Arm64ImageMachine([string]$Path){
 $stream=[IO.File]::OpenRead($Path);$reader=[IO.BinaryReader]::new($stream)
 try{
  if($reader.ReadUInt16() -ne 0x5a4d){throw 'Missing native PE DOS signature'}
  $stream.Position=0x3c;$offset=$reader.ReadUInt32()
  if($offset -lt 64 -or $offset -gt 1048576 -or $offset+6 -gt $stream.Length){throw 'Invalid native PE offset'}
  $stream.Position=$offset
  if($reader.ReadUInt32() -ne 0x4550){throw 'Missing native PE signature'}
  $machine=$reader.ReadUInt16()
  if($machine -ne 0xaa64){throw 'The diagnostic must be a native ARM64 image'}
  return $machine
 }finally{$reader.Dispose();$stream.Dispose()}
}
function Quote-BatchPath([string]$Path){
 if($Path -cnotmatch '^[A-Za-z]:[\\A-Za-z0-9._ ()-]+$'){throw 'Unsupported compiler path characters'}
 return '"'+$Path+'"'
}

if($Action -eq 'Build'){
 if(Test-Path -LiteralPath $directory){throw 'Preserve the existing native diagnostic directory'}
 [void][IO.Directory]::CreateDirectory($directory)
 $report=[ordered]@{schema='bez.windows.native-uia-build.v1';sourceCommit=$env:GITHUB_SHA;runId=$env:GITHUB_RUN_ID;runAttempt=$env:GITHUB_RUN_ATTEMPT;releaseAcceptance=$false;state='preparing';sourceSha256=(Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash.ToLowerInvariant();observerSha256=$observerSha;targetArchitecture='arm64';compilerHostArchitecture=$null;compilerVersion=$null;binarySha256=$null;peMachine=$null;error=$null}
 try{
  $vswhere=Join-Path ([Environment]::GetFolderPath('ProgramFilesX86')) 'Microsoft Visual Studio\Installer\vswhere.exe'
  if(-not (Test-Path -LiteralPath $vswhere)){throw 'Installed Visual Studio discovery tool is absent'}
  $installations=@(& $vswhere -all -products '*' -format json -utf8 | ConvertFrom-Json)
  if($LASTEXITCODE -ne 0){throw 'Visual Studio discovery failed'}
  $selected=$null
  foreach($installation in ($installations | Sort-Object {[version]$_.installationVersion} -Descending)){
   $tools=Join-Path $installation.installationPath 'VC\Tools\MSVC'
   if(-not (Test-Path -LiteralPath $tools)){continue}
   foreach($version in (Get-ChildItem -LiteralPath $tools -Directory | Sort-Object {[version]$_.Name} -Descending)){
    foreach($hostArchitecture in @('arm64','x64')){
     $compiler=Join-Path $version.FullName ('bin\Host'+$hostArchitecture+'\arm64\cl.exe')
     $environment=Join-Path $installation.installationPath 'Common7\Tools\VsDevCmd.bat'
     if((Test-Path -LiteralPath $compiler) -and (Test-Path -LiteralPath $environment)){
      $selected=@{compiler=$compiler;environment=$environment;hostArchitecture=$hostArchitecture;version=$version.Name};break
     }
    }
    if($selected){break}
   }
   if($selected){break}
  }
  if(-not $selected){throw 'Installed Visual Studio has no compiler targeting ARM64'}
  $report.compilerHostArchitecture=$selected.hostArchitecture;$report.compilerVersion=$selected.version
  $object=Join-Path $directory 'native-uia-readonly.obj'
  $batch=Join-Path $directory 'compile-native-uia.cmd'
  $lines=@('@echo off',('call '+(Quote-BatchPath $selected.environment)+' -no_logo -arch=arm64 -host_arch='+$selected.hostArchitecture),
   'if errorlevel 1 exit /b %errorlevel%',
   ((Quote-BatchPath $selected.compiler)+' /nologo /std:c++17 /EHsc /W4 /WX /DUNICODE /D_UNICODE /D_WIN32_WINNT=0x0A00 /Fe'+(Quote-BatchPath $binary)+' /Fo'+(Quote-BatchPath $object)+' '+(Quote-BatchPath $source)+' /link ole32.lib oleaut32.lib user32.lib advapi32.lib wtsapi32.lib uiautomationcore.lib'),
   'exit /b %errorlevel%')
  [IO.File]::WriteAllLines($batch,$lines,[Text.ASCIIEncoding]::new())
  & $env:ComSpec /d /c $batch 2>&1 | Tee-Object -FilePath (Join-Path $directory 'compiler.log')
  if($LASTEXITCODE -ne 0){throw 'Native Windows SDK compile failed; preserve compiler log'}
  $report.peMachine=Get-Arm64ImageMachine $binary
  $report.binarySha256=(Get-FileHash -LiteralPath $binary -Algorithm SHA256).Hash.ToLowerInvariant()
  $report.state='built'
 }catch{
  $report.state='failed';$report.error=@{exceptionType=$_.Exception.GetType().FullName;hresult=$_.Exception.HResult};throw
 }finally{Write-NewReceipt 'build.json' $report}
 return
}

if(-not (Test-Path -LiteralPath (Join-Path $directory 'build.json'))){throw 'Native build receipt is missing'}
$build=Get-Content -LiteralPath (Join-Path $directory 'build.json') -Raw | ConvertFrom-Json
if($build.state -cne 'built' -or $build.sourceCommit -cne $env:GITHUB_SHA -or $build.runId -cne $env:GITHUB_RUN_ID -or $build.runAttempt -cne $env:GITHUB_RUN_ATTEMPT){throw 'Native build receipt identity mismatch'}
if((Get-FileHash -LiteralPath $binary -Algorithm SHA256).Hash.ToLowerInvariant() -cne $build.binarySha256 -or
   (Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash.ToLowerInvariant() -cne $build.sourceSha256){throw 'Native helper bytes changed'}
[void](Get-Arm64ImageMachine $binary)
$shellPath=Join-Path $env:RUNNER_TEMP 'bez-shell-diagnostic/shell-diagnostic.json'
if(-not (Test-Path -LiteralPath $shellPath) -or (Get-Item -LiteralPath $shellPath).Length -gt 131072){throw 'Frozen Shell evidence is missing or oversized'}
$shell=Get-Content -LiteralPath $shellPath -Raw | ConvertFrom-Json
if($shell.diagnosticSourceCommit -cne $env:GITHUB_SHA -or $shell.runId -cne $env:GITHUB_RUN_ID -or $shell.runAttempt -cne $env:GITHUB_RUN_ATTEMPT -or $shell.releaseAcceptance){throw 'Frozen Shell receipt identity mismatch'}
$context=$shell.after;$target=$context.foreground
if($context.station -cne 'WinSta0' -or $context.desktop -cne 'Default' -or $context.inputDesktop -cne 'Default' -or
   $target.className -cne 'Windows.UI.Core.CoreWindow' -or $target.process.imageName -ine 'WWAHost.exe' -or -not $target.visible -or $target.minimized){throw 'Expected ordinary visible privacy window is absent'}
$creation=([uint64]$target.process.createdHigh -shl 32) -bor [uint64]$target.process.createdLow
$request=[ordered]@{schema='bez.windows.native-uia-request.v1';sourceCommit=$env:GITHUB_SHA;runId=$env:GITHUB_RUN_ID;runAttempt=$env:GITHUB_RUN_ATTEMPT;releaseAcceptance=$false;readOnly=$true;binarySha256=$build.binarySha256;shellReceiptSha256=(Get-FileHash -LiteralPath $shellPath -Algorithm SHA256).Hash.ToLowerInvariant();originalGatePassed=$shell.gatePassed;originalGateCleanupPassed=$shell.cleanupPassed;expectedWindow=$target.handle;expectedOwner=$target.process.id;expectedSession=$target.process.sessionId;expectedCreationFileTime=$creation.ToString();maxNodes=128;maxDepth=12;elapsedLimitMs=20000;providerTimeoutMs=1000}
Write-NewReceipt 'request.json' $request
$output=Join-Path $directory 'native-uia.jsonl'
if(Test-Path -LiteralPath $output){throw 'Do not replay an existing native observation'}
& $binary $output ([string]$target.handle) ([string]$target.process.id) $creation.ToString() ([string]$target.process.sessionId)
$nativeExit=$LASTEXITCODE
$result=[ordered]@{schema='bez.windows.native-uia-result.v1';sourceCommit=$env:GITHUB_SHA;runId=$env:GITHUB_RUN_ID;runAttempt=$env:GITHUB_RUN_ATTEMPT;releaseAcceptance=$false;readOnly=$true;originalGatePassed=$shell.gatePassed;nativeExit=$nativeExit;terminal=$null;rawSha256=$null}
if((Test-Path -LiteralPath $output) -and (Get-Item -LiteralPath $output).Length -le 524288){
 $result.rawSha256=(Get-FileHash -LiteralPath $output -Algorithm SHA256).Hash.ToLowerInvariant()
 $lines=@([IO.File]::ReadAllLines($output))
 if($lines.Count -gt 0){$result.terminal=$lines[-1]|ConvertFrom-Json}
}
Write-NewReceipt 'result.json' $result
if($nativeExit -ne 0 -or -not $result.terminal -or $result.terminal.event -cne 'complete'){throw 'Native read-only observation aborted; preserved evidence is not acceptance'}
