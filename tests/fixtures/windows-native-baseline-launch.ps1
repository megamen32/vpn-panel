param([Parameter(Mandatory=$true)][string]$Root,[Parameter(Mandatory=$true)][string]$Scratch)
$ErrorActionPreference='Stop'
. (Join-Path $Root 'scripts/fixtures/windows-native-baseline-launch.ps1')
Initialize-BaselineDiskLauncher
$proof=[ordered]@{schema='bez.windows.baseline.launch.validation.v1';compiled=$true;actualWindowsExecution=[bool]$IsWindows;nativeCases=0;directLauncherExited=$false;descendantAliveAfterDirectExit=$false;descendantDiskHandles=$false;stdoutObserved=$false;stderrObserved=$false;ownedChildStopped=$false;elapsedMilliseconds=$null;launcher=$null;descendant=$null;passed=$false}
if(-not $IsWindows){$proof.passed=$true;$proof|ConvertTo-Json -Compress;return}
$owned=Join-Path ([IO.Path]::GetFullPath($Scratch)) ('baseline [qa] O''Brien 測試 '+[Guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($owned)
$childFile=Join-Path $owned 'child.ps1';$launcherFile=Join-Path $owned 'launcher.ps1'
$ready=Join-Path $owned 'child-ready.json';$stop=Join-Path $owned 'stop'
$stdout=Join-Path $owned 'stdout.log';$stderr=Join-Path $owned 'stderr.log';$failure=$null;$child=$null
$utf8=[Text.UTF8Encoding]::new($false)
[IO.File]::WriteAllText($childFile,@'
param([string]$Root,[string]$Owned)
$ErrorActionPreference='Stop'
. (Join-Path $Root 'scripts/fixtures/windows-native-baseline-launch.ps1')
Initialize-BaselineDiskLauncher
$types=[BezBaselineDiskLauncher]::StandardHandleTypes()
$self=Get-Process -Id $PID
$record=@{pid=$PID;createdUtcTicks=$self.StartTime.ToUniversalTime().Ticks;stdoutType=$types[0];stderrType=$types[1]}
[Console]::WriteLine('owned child stdout');[Console]::Error.WriteLine('owned child stderr')
[IO.File]::WriteAllText((Join-Path $Owned 'child-ready.json.tmp'),($record|ConvertTo-Json -Compress),[Text.UTF8Encoding]::new($false))
[IO.File]::Move((Join-Path $Owned 'child-ready.json.tmp'),(Join-Path $Owned 'child-ready.json'))
$until=[DateTime]::UtcNow.AddSeconds(12)
while(-not [IO.File]::Exists((Join-Path $Owned 'stop')) -and [DateTime]::UtcNow -lt $until){Start-Sleep -Milliseconds 100}
'@,$utf8)
[IO.File]::WriteAllText($launcherFile,@'
param([string]$Root,[string]$Owned)
$ErrorActionPreference='Stop'
$info=[Diagnostics.ProcessStartInfo]::new()
$info.FileName=Join-Path $PSHOME 'pwsh.exe';$info.UseShellExecute=$false;$info.CreateNoWindow=$true
foreach($argument in @('-NoLogo','-NoProfile','-NonInteractive','-File',(Join-Path $Owned 'child.ps1'),'-Root',$Root,'-Owned',$Owned)){[void]$info.ArgumentList.Add($argument)}
# Redirect only stdin so .NET supplies all three startup standard handles.
# stdout/stderr stay inherited disk handles; neither becomes an output pipe.
$info.RedirectStandardInput=$true
$child=[Diagnostics.Process]::Start($info)
$child.StandardInput.Close()
$until=[DateTime]::UtcNow.AddSeconds(8)
while(-not [IO.File]::Exists((Join-Path $Owned 'child-ready.json'))){
 if($child.HasExited -or [DateTime]::UtcNow -gt $until){throw 'Owned disk-handle child did not become ready'}
 Start-Sleep -Milliseconds 50
}
[Console]::WriteLine('direct launcher stdout');[Console]::Error.WriteLine('direct launcher stderr')
$child.Dispose()
'@,$utf8)
function Read-BoundedDisk([string]$Path){
 $stream=[IO.File]::Open($Path,[IO.FileMode]::Open,[IO.FileAccess]::Read,([IO.FileShare]::ReadWrite))
 try{$bytes=[byte[]]::new(4096);$count=$stream.Read($bytes,0,$bytes.Length);return $utf8.GetString($bytes,0,$count)}finally{$stream.Dispose()}
}
try{
 $launch=[BezBaselineDiskLauncher]::Run((Join-Path $PSHOME 'pwsh.exe'),[string[]]@('-NoLogo','-NoProfile','-NonInteractive','-File',$launcherFile,'-Root',$Root,'-Owned',$owned),$owned,$stdout,$stderr,12000)
 $proof.launcher=$launch
 $record=Get-Content -LiteralPath $ready -Raw|ConvertFrom-Json
 $proof.descendant=$record
 $child=Get-Process -Id $record.pid -ErrorAction Stop
 if($child.StartTime.ToUniversalTime().Ticks -ne $record.createdUtcTicks){throw 'Owned disk-handle child identity changed'}
 $proof.directLauncherExited=$launch.DirectExitObserved -and -not $launch.TimedOut -and $launch.ExitCode -eq 0
 $proof.descendantAliveAfterDirectExit=-not $child.HasExited
 $proof.descendantDiskHandles=$record.stdoutType -eq 1 -and $record.stderrType -eq 1 -and $launch.StdoutHandleType -eq 1 -and $launch.StderrHandleType -eq 1
 $proof.stdoutObserved=(Read-BoundedDisk $stdout).Contains('direct launcher stdout') -and (Read-BoundedDisk $stdout).Contains('owned child stdout')
 $proof.stderrObserved=(Read-BoundedDisk $stderr).Contains('direct launcher stderr') -and (Read-BoundedDisk $stderr).Contains('owned child stderr')
 $proof.elapsedMilliseconds=$launch.ElapsedMilliseconds
 if(-not $proof.directLauncherExited -or -not $proof.descendantAliveAfterDirectExit -or -not $proof.descendantDiskHandles -or -not $proof.stdoutObserved -or -not $proof.stderrObserved){throw 'File-backed direct process completion was not demonstrated with a live disk-handle descendant'}
 $proof.nativeCases=1
}catch{$failure=$_.Exception.Message}finally{
 try{
  [IO.File]::WriteAllText($stop,'stop',$utf8)
  if(-not $child -and (Test-Path -LiteralPath $ready)){
   $record=Get-Content -LiteralPath $ready -Raw|ConvertFrom-Json
   $candidate=Get-Process -Id $record.pid -ErrorAction SilentlyContinue
   if($candidate -and $candidate.StartTime.ToUniversalTime().Ticks -eq $record.createdUtcTicks){$child=$candidate}
  }
  if($child){if(-not $child.WaitForExit(5000)){$child.Kill();if(-not $child.WaitForExit(2000)){throw 'Owned regression child survived cleanup'}};$child.Dispose()}
  $proof.ownedChildStopped=$true
  Remove-Item -LiteralPath $owned -Recurse -Force -ErrorAction Stop
 }catch{if($failure){$failure+='; '};$failure+='Cleanup: '+$_.Exception.Message}
}
$proof.passed=-not $failure
$proof|ConvertTo-Json -Depth 6 -Compress
if($failure){throw $failure}
