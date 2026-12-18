param([Parameter(Mandatory=$true)][ValidateSet('Build','Apply','Prepare')][string]$Action)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest

if(-not $IsWindows -or $PSVersionTable.PSVersion.Major -lt 7 -or $env:GITHUB_ACTIONS -cne 'true' -or
   $env:RUNNER_ENVIRONMENT -cne 'github-hosted' -or $env:GITHUB_REPOSITORY -cne 'megamen32/vpn-panel'){
 throw 'Restricted to the disposable public GitHub-hosted Windows runner'
}
if($env:GITHUB_SHA -cnotmatch '^[0-9a-f]{40}$' -or $env:GITHUB_RUN_ID -cnotmatch '^[0-9]+$' -or $env:GITHUB_RUN_ATTEMPT -cnotmatch '^[0-9]+$'){
 throw 'Exact diagnostic source and run identity are required'
}
$directory=Join-Path $env:RUNNER_TEMP 'bez-native-privacy-ab'
$source=Join-Path $PSScriptRoot 'windows-native-privacy-ab.cpp'
$binary=Join-Path $directory 'native-privacy-ab.exe'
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
 $report=[ordered]@{schema='bez.windows.native-privacy-build.v1';sourceCommit=$env:GITHUB_SHA;runId=$env:GITHUB_RUN_ID;runAttempt=$env:GITHUB_RUN_ATTEMPT;releaseAcceptance=$false;state='preparing';sourceSha256=(Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash.ToLowerInvariant();observerSha256=$observerSha;targetArchitecture='arm64';compilerHostArchitecture=$null;compilerVersion=$null;binarySha256=$null;peMachine=$null;error=$null}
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
  $object=Join-Path $directory 'native-privacy-ab.obj'
  $batch=Join-Path $directory 'compile-native-privacy.cmd'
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


function Get-PrivacyReadinessDecision {
 param([Parameter(Mandatory=$true)][ValidateSet('Apply','Prepare')][string]$Mode,
       [Parameter(Mandatory=$true)]$Report)
 # This decision consumes only receipts already admitted by the unchanged
 # identity, cleanup and native-completion checks. It performs no UI or I/O.
 $before=$Report.beforeProbe;$after=$Report.afterProbe
 $causality=($Report.state -ceq 'privacy-completed' -and $null -ne $before -and
  -not $before.gatePassed -and $before.cleanupPassed -and $null -eq $before.error -and
  $null -ne $after -and $after.gatePassed -and $after.cleanupPassed -and
  $null -eq $after.error -and $Report.errors.Count -eq 0)
 $alreadyReady=($Report.state -ceq 'already-ready' -and $null -ne $before -and
  $before.gatePassed -and $before.cleanupPassed -and $null -eq $before.error -and
  $null -ne $after -and $after.gatePassed -and $after.cleanupPassed -and $null -eq $after.error -and
  $null -eq $Report.nativeChild -and $null -eq $Report.nativeTerminal -and $null -eq $Report.rawSha256 -and
  $Report.errors.Count -eq 0)
 $readiness=($Mode -ceq 'Prepare' -and ($causality -or $alreadyReady))
 return [pscustomobject]@{causalityProved=$causality;readinessPassed=$readiness;passed=($causality -or $readiness)}
}

function Read-BoundedJson([string]$Path,[long]$Maximum=131072){
 $item=Get-Item -LiteralPath $Path
 if($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $item.Length -gt $Maximum){throw 'Receipt is not a bounded regular file'}
 return [IO.File]::ReadAllText($item.FullName)|ConvertFrom-Json
}
function Get-PrivacySearchClassification {
 param([object]$Before,[object]$After,[object]$Attestation,[uint32]$ExpectedSession)
 $candidate=$false
 try{
  if($ExpectedSession -eq 0 -or $null -eq $Before -or $null -eq $After){throw 'Missing same-session observations'}
  foreach($snapshot in @($Before,$After)){
   if($snapshot.station -cne 'WinSta0' -or $snapshot.desktop -cne 'Default' -or $snapshot.inputDesktop -cne 'Default' -or
      $snapshot.inputDesktopError -ne 0 -or $snapshot.sessionState -ne 0 -or $snapshot.sessionStateError -ne 0 -or
      $snapshot.process.sessionId -ne $ExpectedSession -or $snapshot.windowsTruncated -isnot [bool] -or $snapshot.windowsTruncated){throw 'Ordinary desktop observation changed'}
   $window=$snapshot.foreground;$process=$window.process
   if($null -eq $window -or $null -eq $process -or $process.imageName -cne 'SearchHost.exe' -or
      $window.className -cne 'Windows.UI.Core.CoreWindow' -or $window.visible -isnot [bool] -or -not $window.visible -or
      $window.minimized -isnot [bool] -or $window.minimized -or [long]$window.handle -le 0 -or
      $window.right -le $window.left -or $window.bottom -le $window.top -or [long]$process.id -le 0 -or
      $process.sessionId -ne $ExpectedSession -or $process.processMachine -ne 0 -or $process.nativeMachine -ne 43620 -or
      $process.integrityRid -ne 4096 -or $process.openError -ne 0 -or $process.architectureError -ne 0 -or $process.tokenError -ne 0){throw 'Not the observed native Windows Search surface'}
  }
  $first=$Before.foreground;$last=$After.foreground
  if($first.handle -ne $last.handle -or $first.process.id -ne $last.process.id -or
     $first.process.createdLow -ne $last.process.createdLow -or $first.process.createdHigh -ne $last.process.createdHigh){throw 'Search identity changed between observations'}
  $creation=([uint64]$last.process.createdHigh -shl 32) -bor [uint64]$last.process.createdLow
  if($creation -eq 0){throw 'Missing observed process creation identity'}
  $candidate=$true
  if($null -eq $Attestation){return [pscustomobject]@{candidate=$true;accepted=$false;reason='query-required'}}
  if($Attestation.readOnly -isnot [bool] -or -not $Attestation.readOnly -or
     $Attestation.handleClosed -isnot [bool] -or -not $Attestation.handleClosed -or
     $Attestation.inheritable -isnot [bool] -or $Attestation.inheritable -or $Attestation.accessMask -ne 4096 -or
     $Attestation.processId -ne $last.process.id -or [string]$Attestation.creationBefore -cne [string]$creation -or
     [string]$Attestation.creationAfter -cne [string]$creation -or $Attestation.sessionBefore -ne $ExpectedSession -or
     $Attestation.sessionAfter -ne $ExpectedSession -or $Attestation.processMachine -ne 0 -or $Attestation.nativeMachine -ne 43620 -or
     $Attestation.exitCodeBefore -ne 259 -or $Attestation.exitCodeAfter -ne 259 -or
     $Attestation.foregroundBefore -ne $last.handle -or $Attestation.foregroundAfter -ne $last.handle -or
     $Attestation.ownerBefore -ne $last.process.id -or $Attestation.ownerAfter -ne $last.process.id){throw 'Held query identity did not match the observed window'}
  $windows=[string]$Attestation.windowsDirectory
  if($windows -cnotmatch '^[A-Za-z]:\\[^\r\n/]+$' -or $windows.Contains('..')){throw 'The canonical Windows directory is absent'}
  $expected=$windows.TrimEnd('\')+'\SystemApps\MicrosoftWindows.Client.CBS_cw5n1h2txyewy\SearchHost.exe'
  if(-not [StringComparer]::OrdinalIgnoreCase.Equals([string]$Attestation.imagePath,$expected)){throw 'The exact system Windows Search package image did not match'}
  return [pscustomobject]@{candidate=$true;accepted=$true;reason='verified-system-search'}
 }catch{
  return [pscustomobject]@{candidate=$candidate;accepted=$false;reason=if($candidate){'query-identity-mismatch'}else{'observation-mismatch'}}
 }
}

function Initialize-PrivacyChildIdentity {
 if('BezPrivacyChildIdentity' -as [type]){return}
 Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;
public static class BezPrivacyChildIdentity {
 [DllImport("kernel32.dll", CharSet=CharSet.Unicode, ExactSpelling=true, SetLastError=true)]
 [return: MarshalAs(UnmanagedType.Bool)]
 static extern bool QueryFullProcessImageNameW(IntPtr process, uint flags, StringBuilder image, ref uint size);
 public static string ImagePath(IntPtr process) {
  if(process==IntPtr.Zero || process==new IntPtr(-1))throw new ArgumentException("A held process handle is required");
  var image=new StringBuilder(32768);uint size=(uint)image.Capacity;
  if(!QueryFullProcessImageNameW(process,0,image,ref size))throw new Win32Exception(Marshal.GetLastWin32Error());
  if(size==0 || size>=image.Capacity)throw new InvalidOperationException("Invalid process image path length");
  return image.ToString();
 }
 [StructLayout(LayoutKind.Sequential)]
 struct NativeFileTime { public uint low; public uint high; }
 [DllImport("kernel32.dll", ExactSpelling=true, SetLastError=true)]
 static extern IntPtr OpenProcess(uint access, [MarshalAs(UnmanagedType.Bool)] bool inherit, uint processId);
 [DllImport("kernel32.dll", ExactSpelling=true, SetLastError=true)]
 [return: MarshalAs(UnmanagedType.Bool)]
 static extern bool CloseHandle(IntPtr handle);
 [DllImport("kernel32.dll", ExactSpelling=true, SetLastError=true)]
 static extern uint GetProcessId(IntPtr process);
 [DllImport("kernel32.dll", ExactSpelling=true, SetLastError=true)]
 [return: MarshalAs(UnmanagedType.Bool)]
 static extern bool GetProcessTimes(IntPtr process, out NativeFileTime created, out NativeFileTime exited, out NativeFileTime kernel, out NativeFileTime user);
 [DllImport("kernel32.dll", ExactSpelling=true, SetLastError=true)]
 [return: MarshalAs(UnmanagedType.Bool)]
 static extern bool ProcessIdToSessionId(uint processId, out uint session);
 [DllImport("kernel32.dll", ExactSpelling=true, SetLastError=true)]
 [return: MarshalAs(UnmanagedType.Bool)]
 static extern bool GetExitCodeProcess(IntPtr process, out uint code);
 [DllImport("kernel32.dll", ExactSpelling=true, SetLastError=true)]
 [return: MarshalAs(UnmanagedType.Bool)]
 static extern bool IsWow64Process2(IntPtr process, out ushort machine, out ushort nativeMachine);
 [DllImport("kernel32.dll", CharSet=CharSet.Unicode, ExactSpelling=true, SetLastError=true)]
 static extern uint GetWindowsDirectoryW(StringBuilder directory, uint capacity);
 [DllImport("user32.dll", ExactSpelling=true)]
 static extern IntPtr GetForegroundWindow();
 [DllImport("user32.dll", ExactSpelling=true, SetLastError=true)]
 static extern uint GetWindowThreadProcessId(IntPtr window, out uint processId);
 public sealed class SearchIdentity {
  public bool readOnly=true, inheritable=false, handleClosed=false;
  public uint accessMask=0x1000, processId, sessionBefore, sessionAfter, exitCodeBefore, exitCodeAfter, ownerBefore, ownerAfter;
  public ushort processMachine, nativeMachine;
  public long foregroundBefore, foregroundAfter;
  public string creationBefore, creationAfter, imagePath, windowsDirectory;
 }
 static string CreationIdentity(IntPtr process) {
  NativeFileTime created, exited, kernel, user;
  if(!GetProcessTimes(process,out created,out exited,out kernel,out user))throw new Win32Exception(Marshal.GetLastWin32Error());
  return (((ulong)created.high<<32)|created.low).ToString(System.Globalization.CultureInfo.InvariantCulture);
 }
 public static SearchIdentity ObserveSearchProcess(uint processId, long observedWindow) {
  if(processId==0 || observedWindow<=0)throw new ArgumentException("A positive observed process and window identity is required");
  var result=new SearchIdentity();
  IntPtr foreground=GetForegroundWindow();result.foregroundBefore=foreground.ToInt64();
  if(GetWindowThreadProcessId(foreground,out result.ownerBefore)==0)throw new Win32Exception(Marshal.GetLastWin32Error());
  if(result.foregroundBefore!=observedWindow || result.ownerBefore!=processId)throw new InvalidOperationException("The observed foreground changed before read-only attestation");
  IntPtr process=OpenProcess(0x1000,false,processId);
  if(process==IntPtr.Zero)throw new Win32Exception(Marshal.GetLastWin32Error());
  try {
   result.processId=GetProcessId(process);
   if(result.processId==0)throw new Win32Exception(Marshal.GetLastWin32Error());
   result.creationBefore=CreationIdentity(process);
   if(!GetExitCodeProcess(process,out result.exitCodeBefore) || !ProcessIdToSessionId(result.processId,out result.sessionBefore)
      || !IsWow64Process2(process,out result.processMachine,out result.nativeMachine))throw new Win32Exception(Marshal.GetLastWin32Error());
   result.imagePath=System.IO.Path.GetFullPath(ImagePath(process));
   var windows=new StringBuilder(32768);uint length=GetWindowsDirectoryW(windows,(uint)windows.Capacity);
   if(length==0)throw new Win32Exception(Marshal.GetLastWin32Error());
   if(length>=windows.Capacity)throw new InvalidOperationException("The Windows directory exceeded its fixed bound");
   result.windowsDirectory=System.IO.Path.GetFullPath(windows.ToString());
   result.creationAfter=CreationIdentity(process);
   if(!GetExitCodeProcess(process,out result.exitCodeAfter) || !ProcessIdToSessionId(result.processId,out result.sessionAfter))throw new Win32Exception(Marshal.GetLastWin32Error());
   foreground=GetForegroundWindow();result.foregroundAfter=foreground.ToInt64();
   if(GetWindowThreadProcessId(foreground,out result.ownerAfter)==0)throw new Win32Exception(Marshal.GetLastWin32Error());
  } finally {
   if(!CloseHandle(process))throw new Win32Exception(Marshal.GetLastWin32Error());
   result.handleClosed=true;
  }
  return result;
 }
}
'@
}
function Get-ChildFailure([System.Management.Automation.ErrorRecord]$Failure,[string]$Stage){
 $identifier=[string]$Failure.FullyQualifiedErrorId
 if($identifier.Length -gt 160){$identifier=$identifier.Substring(0,160)}
 $line=if($null -ne $Failure.InvocationInfo){$Failure.InvocationInfo.ScriptLineNumber}else{0}
 return [ordered]@{stage=$Stage;exceptionType=$Failure.Exception.GetType().FullName;hresult=$Failure.Exception.HResult;errorId=$identifier;scriptLine=$line}
}
function Invoke-OwnedChild([string]$Kind,[string]$Executable,[string[]]$Arguments,[int]$TimeoutMs,[string]$ChildTemp=''){
 $record=[ordered]@{kind=$Kind;sourceCommit=$env:GITHUB_SHA;runId=$env:GITHUB_RUN_ID;runAttempt=$env:GITHUB_RUN_ATTEMPT;releaseAcceptance=$false;timeoutMs=$TimeoutMs;stage='preparing';started=$false;identity=$null;exitCode=$null;timedOut=$false;terminatedOwnedChild=$false;childExited=$false;stdoutCompleted=$false;stderrCompleted=$false;outputTruncated=$false;error=$null;cleanupError=$null;outputError=$null}
 $info=[Diagnostics.ProcessStartInfo]::new();$info.FileName=$Executable;$info.WorkingDirectory=$directory
 $info.UseShellExecute=$false;$info.CreateNoWindow=$true;$info.RedirectStandardOutput=$true;$info.RedirectStandardError=$true
 foreach($argument in $Arguments){[void]$info.ArgumentList.Add($argument)}
 if($ChildTemp){$info.Environment['RUNNER_TEMP']=$ChildTemp}
 $child=[Diagnostics.Process]::new();$child.StartInfo=$info
 $stdout=$null;$stderr=$null
 try{
  $record.stage='identity-adapter';Initialize-PrivacyChildIdentity
  $record.stage='start'
  if(-not $child.Start()){throw 'Owned diagnostic child did not start'}
  $record.started=$true
  # Retain this exact process handle. Cleanup never looks up an unpinned PID
  # and never terminates descendants or the Explorer/WWAHost under observation.
  [void]$child.Handle
  $record.stage='capture-streams'
  $stdout=$child.StandardOutput.ReadToEndAsync();$stderr=$child.StandardError.ReadToEndAsync()
  $record.stage='query-held-image'
  $actualImage=[BezPrivacyChildIdentity]::ImagePath($child.Handle)
  if(-not [StringComparer]::OrdinalIgnoreCase.Equals([IO.Path]::GetFullPath($actualImage),[IO.Path]::GetFullPath($Executable))){throw 'Owned diagnostic child image identity changed'}
  $record.stage='record-identity'
  $record.identity=[ordered]@{id=$child.Id;startedUtcTicks=[string]$child.StartTime.ToUniversalTime().Ticks;sessionId=$child.SessionId;path=$actualImage}
  Write-NewReceipt ($Kind+'-started.json') $record
  $record.stage='bounded-wait'
  if(-not $child.WaitForExit($TimeoutMs)){
   $record.timedOut=$true
   $child.Kill();$record.terminatedOwnedChild=$true
   if(-not $child.WaitForExit(5000)){throw 'Owned diagnostic child did not stop within its cleanup budget'}
  }
  $record.childExited=$child.HasExited
  if($record.childExited){$record.exitCode=$child.ExitCode}
  $record.stage='exited'
 }catch{
  $record.error=Get-ChildFailure $_ $record.stage
 }finally{
  if($record.started -and -not $child.HasExited){
   try{$child.Kill();$record.terminatedOwnedChild=$true;$record.childExited=$child.WaitForExit(5000)}
   catch{$record.cleanupError=Get-ChildFailure $_ 'owned-child-cleanup';if($null -eq $record.error){$record.error=$record.cleanupError}}
  }
  if($record.started -and $child.HasExited){$record.childExited=$true;$record.exitCode=$child.ExitCode}
  # Capture bounded output even when identity/readback failed. Do not lose the
  # original error or retry a child merely because its receipt is incomplete.
  foreach($entry in @(@{name='stdout';task=$stdout},@{name='stderr';task=$stderr})){
   if($null -eq $entry.task){continue}
   try{
    $completed=$entry.task.Wait(1000);$record[$entry.name+'Completed']=$completed
    if($completed){
     $value=$entry.task.Result
     if($value.Length -gt 65536){$record.outputTruncated=$true;$value=$value.Substring(0,65536)}
     [IO.File]::WriteAllText((Join-Path $directory ($Kind+'.'+$entry.name)),$value,[Text.UTF8Encoding]::new($false))
    }
   }catch{$record.outputError=Get-ChildFailure $_ ('capture-'+$entry.name);if($null -eq $record.error){$record.error=$record.outputError}}
  }
  $child.Dispose()
  Write-NewReceipt ($Kind+'-child.json') $record
 }
 return [pscustomobject]$record
}
function Test-ChildCompletion($Child){
 return ($Child.started -and $Child.childExited -and -not $Child.timedOut -and -not $Child.terminatedOwnedChild -and
         $Child.stdoutCompleted -and $Child.stderrCompleted -and -not $Child.outputTruncated -and $null -eq $Child.error)
}
function Invoke-FrozenShell([ValidateSet('before','after')][string]$Phase){
 if((Get-FileHash -LiteralPath $observer -Algorithm SHA256).Hash.ToLowerInvariant() -cne $observerSha){throw 'Frozen Shell observer bytes changed'}
 $phaseRoot=Join-Path $directory $Phase
 if(Test-Path -LiteralPath $phaseRoot){throw 'Preserve the previous Shell phase evidence'}
 [void][IO.Directory]::CreateDirectory($phaseRoot)
 $shellHost=Join-Path $PSHOME 'pwsh.exe'
 [void](Get-Arm64ImageMachine $shellHost)
 $child=Invoke-OwnedChild ($Phase+'-shell') $shellHost @('-NoLogo','-NoProfile','-NonInteractive','-File',$observer) 30000 $phaseRoot
 $path=Join-Path $phaseRoot 'bez-shell-diagnostic/shell-diagnostic.json'
 $result=[ordered]@{phase=$Phase;child=$child;receipt=$path;receiptSha256=$null;desktopReceiptSha256=$null;gatePassed=$false;cleanupPassed=$false;record=$null;desktopRecord=$null;error=$null}
 try{
  $shell=Read-BoundedJson $path
  if($shell.schema -cne 'bez.windows.shell.diagnostic.v1' -or $shell.diagnosticSourceCommit -cne $env:GITHUB_SHA -or
     $shell.runId -cne $env:GITHUB_RUN_ID -or $shell.runAttempt -cne $env:GITHUB_RUN_ATTEMPT -or
     $shell.fixtureSourceCommit -cne '22e80881f7a73a28d3769ba6fb80fe1d50bdb148' -or $shell.releaseAcceptance -ne $false){throw 'Frozen Shell receipt identity mismatch'}
  foreach($name in $fixtures.Keys){if($shell.fixtureSha256.$name -cne $fixtures[$name]){throw 'Frozen Shell receipt fixture identity mismatch'}}
  $result.receiptSha256=(Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
  $result.record=$shell;$result.gatePassed=($shell.gatePassed -eq $true);$result.cleanupPassed=($shell.cleanupPassed -eq $true)
  $desktopPath=Join-Path $phaseRoot 'bez-shell-diagnostic/desktop-fixture.json'
  $desktop=Read-BoundedJson $desktopPath
  if($desktop.schema -cne 'bez.windows.desktop.fixture.v1' -or $desktop.sourceCommit -cne $env:GITHUB_SHA -or
     $desktop.runId -cne $env:GITHUB_RUN_ID -or $desktop.runAttempt -cne $env:GITHUB_RUN_ATTEMPT){throw 'Actual desktop fixture receipt identity mismatch'}
  $result.desktopReceiptSha256=(Get-FileHash -LiteralPath $desktopPath -Algorithm SHA256).Hash.ToLowerInvariant();$result.desktopRecord=$desktop
  if(-not (Test-ChildCompletion $child)){throw 'Frozen Shell child did not complete within its bounds'}
  $expectedExit=if($result.gatePassed -and $result.cleanupPassed){0}else{1}
  if($child.exitCode -ne $expectedExit){throw 'Frozen Shell exit disagrees with its actual gate receipt'}
 }catch{$result.error=@{exceptionType=$_.Exception.GetType().FullName;hresult=$_.Exception.HResult}}
 return [pscustomobject]$result
}

$build=Read-BoundedJson (Join-Path $directory 'build.json')
if($build.state -cne 'built' -or $build.sourceCommit -cne $env:GITHUB_SHA -or $build.runId -cne $env:GITHUB_RUN_ID -or
   $build.runAttempt -cne $env:GITHUB_RUN_ATTEMPT -or $build.releaseAcceptance -ne $false){throw 'Native build receipt identity mismatch'}
if((Get-FileHash -LiteralPath $binary -Algorithm SHA256).Hash.ToLowerInvariant() -cne $build.binarySha256 -or
   (Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash.ToLowerInvariant() -cne $build.sourceSha256){throw 'Native helper bytes changed'}
[void](Get-Arm64ImageMachine $binary)
$fixtures=[ordered]@{
 'windows-native-desktop.ps1'='cf94a0930e696b8051fad5889e44c0904598504b02b5d0dbe0cfac896e64d93f'
 'windows-native-notification.ps1'='a10274b50e4661f021284e049fe398fa892b634ba1a7186bd77b5e23efbeb4e1'
}
foreach($name in $fixtures.Keys){
 if((Get-FileHash -LiteralPath (Join-Path $PSScriptRoot $name) -Algorithm SHA256).Hash.ToLowerInvariant() -cne $fixtures[$name]){throw 'The audited independent Shell fixture changed'}
}
foreach($name in @('apply-intent.json','result.json','native-privacy.jsonl','before','after')){
 if(Test-Path -LiteralPath (Join-Path $directory $name)){throw 'Do not replay an existing native privacy A/B attempt'}
}
$schema=if($Action -ceq 'Prepare'){'bez.windows.native-privacy-shell.readiness.v1'}else{'bez.windows.native-privacy-shell.ab.v1'}
$report=[ordered]@{schema=$schema;mode=$Action;sourceCommit=$env:GITHUB_SHA;runId=$env:GITHUB_RUN_ID;runAttempt=$env:GITHUB_RUN_ATTEMPT;releaseAcceptance=$false;state='starting';binarySha256=$build.binarySha256;sourceSha256=$build.sourceSha256;observerSha256=$observerSha;fixtureSha256=$fixtures;beforeProbe=$null;afterProbe=$null;nativeChild=$null;nativeTerminal=$null;rawSha256=$null;causalityProved=$false;readinessPassed=$false;errors=@()}
Write-NewReceipt 'apply-intent.json' ([ordered]@{schema=$report.schema;mode=$Action;sourceCommit=$env:GITHUB_SHA;runId=$env:GITHUB_RUN_ID;runAttempt=$env:GITHUB_RUN_ATTEMPT;releaseAcceptance=$false;binarySha256=$build.binarySha256;sourceSha256=$build.sourceSha256;observerSha256=$observerSha;fixtureSha256=$fixtures;nativeTimeoutMs=90000;nativeElapsedLimitMs=60000;shellPhaseTimeoutMs=30000;replayAllowed=$false})
try{
 $report.beforeProbe=Invoke-FrozenShell 'before'
 if($report.beforeProbe.error -or -not $report.beforeProbe.cleanupPassed){throw 'The unchanged before-probe did not complete and clean up'}
 if($report.beforeProbe.gatePassed){$report.state=if($Action -ceq 'Prepare'){'already-ready'}else{'not-reproduced'}}
 else{
  $desktop=$report.beforeProbe.desktopRecord;$notification=$desktop.notificationProbe;$probe=$notification.probe
  if($desktop.before.shellPresent -ne $true -or $null -ne $desktop.ownedProcess -or
     $notification.schema -cne 'bez.windows.notification.probe.v1' -or $notification.sourceCommit -cne $env:GITHUB_SHA -or
     $notification.runId -cne $env:GITHUB_RUN_ID -or $notification.runAttempt -cne $env:GITHUB_RUN_ATTEMPT -or
     $probe.windowCreated -ne $true -or $probe.windowDestroyed -ne $true -or $probe.classUnregistered -ne $true -or
     $probe.addAccepted -ne $false -or $probe.rectHresult -eq 0){throw 'The actual unchanged notification-area failure was not reproduced'}
  $context=$report.beforeProbe.record.after;$window=$context.foreground
  if($context.processArchitecture -cne 'Arm64' -or $context.osArchitecture -cne 'Arm64' -or $context.station -cne 'WinSta0' -or
     $context.desktop -cne 'Default' -or $context.inputDesktop -cne 'Default' -or $context.sessionState -ne 0){throw 'The native ARM64 ordinary interactive desktop is absent'}
  if($null -eq $window -or $window.className -cne 'Windows.UI.Core.CoreWindow' -or -not $window.visible -or $window.minimized -or
     $window.process.imageName -ine 'WWAHost.exe' -or $window.process.sessionId -ne $context.process.sessionId -or
     $window.process.processMachine -ne 0 -or $window.process.nativeMachine -ne 43620 -or
     $window.process.openError -ne 0 -or $window.process.architectureError -ne 0 -or $window.process.tokenError -ne 0){throw 'The exact observed native privacy window is absent'}
  if($context.shell.id -le 0 -or $context.shell.sessionId -ne $context.process.sessionId -or $context.shell.imageName -ine 'explorer.exe' -or
     @($context.windows|Where-Object {$_.className -ceq 'Shell_OOBEProxy' -and $_.process.id -eq $context.shell.id -and $_.visible}).Count -ne 1){throw 'The independent Shell and unique first-logon proxy are not present'}
  $creation=([uint64]$window.process.createdHigh -shl 32) -bor [uint64]$window.process.createdLow
  if($creation -eq 0){throw 'The observed privacy process creation time is unavailable'}
  Write-NewReceipt 'request.json' ([ordered]@{schema='bez.windows.native-privacy-request.v1';sourceCommit=$env:GITHUB_SHA;runId=$env:GITHUB_RUN_ID;runAttempt=$env:GITHUB_RUN_ATTEMPT;releaseAcceptance=$false;readOnly=$false;binarySha256=$build.binarySha256;sourceSha256=$build.sourceSha256;shellReceiptSha256=$report.beforeProbe.receiptSha256;expectedWindow=$window.handle;expectedOwner=$window.process.id;expectedSession=$window.process.sessionId;expectedCreationFileTime=$creation.ToString();maxNodes=128;maxDepth=12;elapsedLimitMs=60000;providerTimeoutMs=1000})
  $output=Join-Path $directory 'native-privacy.jsonl'
  $report.state='privacy-intervention'
  $report.nativeChild=Invoke-OwnedChild 'native-privacy' $binary @($output,[string]$window.handle,[string]$window.process.id,$creation.ToString(),[string]$window.process.sessionId) 90000
  if(-not (Test-ChildCompletion $report.nativeChild) -or $report.nativeChild.exitCode -ne 0){throw 'The bounded native privacy child did not complete successfully'}
  $file=Get-Item -LiteralPath $output
  if($file.PSIsContainer -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $file.Length -gt 524288){throw 'Native privacy evidence is not a bounded regular file'}
  $lines=@([IO.File]::ReadAllLines($output))
  if($lines.Count -lt 2 -or $lines.Count -gt 2048){throw 'Native privacy evidence line count is invalid'}
  $admitted=$lines[0]|ConvertFrom-Json;$terminal=$lines[-1]|ConvertFrom-Json
  $report.rawSha256=(Get-FileHash -LiteralPath $output -Algorithm SHA256).Hash.ToLowerInvariant();$report.nativeTerminal=$terminal
  if($admitted.event -cne 'admitted' -or $admitted.schema -cne 'bez.windows.native-privacy-ab.v1' -or $admitted.releaseAcceptance -ne $false -or
     $admitted.readOnly -ne $false -or $admitted.elapsedLimitMs -ne 60000 -or $admitted.maxNodes -ne 128 -or $admitted.maxDepth -ne 12 -or
     $admitted.identity.window -ne $window.handle -or $admitted.identity.pid -ne $window.process.id -or
     $admitted.identity.session -ne $window.process.sessionId -or $admitted.identity.creationFileTime -cne $creation.ToString() -or
     $admitted.identity.helperPid -ne $report.nativeChild.identity.id -or $admitted.identity.sameUser -ne $true -or
     $admitted.identity.processMachine -ne 0 -or $admitted.identity.nativeMachine -ne 43620 -or
     $admitted.identity.helperProcessMachine -ne 0 -or $admitted.identity.helperNativeMachine -ne 43620){throw 'Native privacy admission does not match the owned child and exact observed window'}
  if($terminal.event -cne 'complete' -or $terminal.releaseAcceptance -ne $false -or $terminal.readOnly -ne $false -or
     $terminal.privacyAccepted -ne $true -or $terminal.originalWindowRetired -ne $true -or $terminal.acceptCalls -ne 1){throw 'Native privacy completion is not actual bounded acceptance of the observed page'}
  $report.state='privacy-completed'
 }
}catch{
 $report.state='aborted';$report.errors+=@{phase='intervention';exceptionType=$_.Exception.GetType().FullName;hresult=$_.Exception.HResult;reason=$_.Exception.Message}
}finally{
 try{$report.afterProbe=Invoke-FrozenShell 'after'}
 catch{$report.errors+=@{phase='after-probe';exceptionType=$_.Exception.GetType().FullName;hresult=$_.Exception.HResult}}
 if($report.state -ceq 'privacy-completed' -and $null -ne $report.afterProbe -and $null -ne $report.afterProbe.record){
  try{
   $after=$report.afterProbe.record.after
   if($after.station -cne 'WinSta0' -or $after.desktop -cne 'Default' -or $after.inputDesktop -cne 'Default' -or
      $after.sessionState -ne 0 -or $after.process.sessionId -ne $context.process.sessionId -or $after.windowsTruncated){throw 'The ordinary same-session desktop could not be confirmed after privacy acceptance'}
   if(@($after.windows|Where-Object {$_.className -ceq 'Shell_OOBEProxy' -and $_.visible}).Count -ne 0){throw 'The first-logon proxy remained visible'}
   if($null -ne $after.foreground -and $after.foreground.process.imageName -ceq 'SearchHost.exe'){
    $search=[ordered]@{schema='bez.windows.post-privacy.search-identity.v1';sourceCommit=$env:GITHUB_SHA;runId=$env:GITHUB_RUN_ID;runAttempt=$env:GITHUB_RUN_ATTEMPT;releaseAcceptance=$false;readOnly=$true;classification=$null;attestation=$null;error=$null}
    try{
     $search.classification=Get-PrivacySearchClassification -Before $report.afterProbe.record.before -After $after -Attestation $null -ExpectedSession $context.process.sessionId
     if(-not $search.classification.candidate){throw 'The Search foreground observations were not an eligible same-session identity'}
     Initialize-PrivacyChildIdentity
     $search.attestation=[BezPrivacyChildIdentity]::ObserveSearchProcess([uint32]$after.foreground.process.id,[long]$after.foreground.handle)
     $search.classification=Get-PrivacySearchClassification -Before $report.afterProbe.record.before -After $after -Attestation $search.attestation -ExpectedSession $context.process.sessionId
     if(-not $search.classification.accepted){throw 'The observed Search foreground did not match the held system-package process identity'}
    }catch{
     $search.error=@{exceptionType=$_.Exception.GetType().FullName;hresult=$_.Exception.HResult};throw
    }finally{Write-NewReceipt 'after-search-identity.json' $search}
   }
   elseif($null -eq $after.foreground -or $after.foreground.process.imageName -cnotin @('explorer.exe','WindowsTerminal.exe','hosted-compute-agent','hosted-compute-agent.exe','wsl.exe','conhost.exe','pwsh.exe','powershell.exe')){throw 'An unknown, account, restart or security window followed privacy completion'}
  }catch{$report.errors+=@{phase='after-observation';exceptionType=$_.Exception.GetType().FullName;hresult=$_.Exception.HResult;reason=$_.Exception.Message}}
 }
 $decision=Get-PrivacyReadinessDecision -Mode $Action -Report $report
 $report.causalityProved=$decision.causalityProved;$report.readinessPassed=$decision.readinessPassed
 # Full bounded observer/desktop receipts are preserved as their original files.
 # Keep references and hashes here rather than duplicating the window census.
 foreach($phase in @($report.beforeProbe,$report.afterProbe)){
  if($null -ne $phase){$phase.PSObject.Properties.Remove('record');$phase.PSObject.Properties.Remove('desktopRecord')}
 }
 Write-NewReceipt 'result.json' $report
}
if($Action -ceq 'Prepare'){
 if(-not $report.readinessPassed){throw 'Native ARM Shell readiness was not proved; preserve all raw evidence'}
 if($report.state -ceq 'already-ready'){Write-Host 'Native ARM Shell already ready: no native privacy child or UI effects; releaseAcceptance=False'}
 else{Write-Host 'Native ARM Shell readiness: bounded privacy preparation completed and unchanged Shell gate passed; releaseAcceptance=False'}
}else{
 if(-not $report.causalityProved){throw 'Native privacy A/B did not prove causality; preserve all raw evidence'}
 Write-Host 'Native privacy A/B: unchanged Shell gate failed before, passed after; releaseAcceptance=False'
}
