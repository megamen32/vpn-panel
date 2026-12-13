param(
 [Parameter(Mandatory=$true)][ValidateSet('Start','Stop')][string]$Action,
 [Parameter(Mandatory=$true)][string]$Receipt
)
$ErrorActionPreference='Stop'

function Test-DesktopProcessIdentity($Expected,$Observed) {
 if($null -eq $Expected -or $null -eq $Observed){return $false}
 try {
  if([string]$Expected.id -cnotmatch '^[1-9][0-9]*$' -or [string]$Observed.id -cnotmatch '^[1-9][0-9]*$'){return $false}
  if([string]$Expected.startedUtcTicks -cnotmatch '^[1-9][0-9]*$' -or [string]$Observed.startedUtcTicks -cnotmatch '^[1-9][0-9]*$'){return $false}
  return ([int]$Expected.id -eq [int]$Observed.id -and
   [long]$Expected.startedUtcTicks -eq [long]$Observed.startedUtcTicks -and
   [int]$Expected.sessionId -eq [int]$Observed.sessionId -and
   -not [string]::IsNullOrWhiteSpace([string]$Expected.path) -and
   [StringComparer]::OrdinalIgnoreCase.Equals([string]$Expected.path,[string]$Observed.path))
 } catch {return $false}
}
function Get-DesktopProcessIdentity([Diagnostics.Process]$Process) {
 # Pin the handle before taking the identity or terminating the owned process.
 [void]$Process.Handle
 return [ordered]@{id=$Process.Id;startedUtcTicks=[string]$Process.StartTime.ToUniversalTime().Ticks;sessionId=$Process.SessionId;path=$Process.Path}
}
function Stop-OwnedDesktopProcess($Identity) {
 if($null -eq $Identity){return}
 $process=Get-Process -Id ([int]$Identity.id) -ErrorAction SilentlyContinue
 if($null -eq $process){return}
 try {
  $observed=Get-DesktopProcessIdentity $process
  if(-not (Test-DesktopProcessIdentity $Identity $observed)){throw 'Desktop fixture identity changed; preserving the process'}
  $process.Kill()
  if(-not $process.WaitForExit(5000)){throw 'Owned desktop fixture did not stop'}
 } finally {$process.Dispose()}
}
function Write-DesktopReceipt($Value) {
 $parent=Split-Path -Parent $Receipt
 [void][IO.Directory]::CreateDirectory($parent)
 $temporary=$Receipt+'.tmp'
 [IO.File]::WriteAllText($temporary,($Value|ConvertTo-Json -Depth 20),[Text.UTF8Encoding]::new($false))
 Move-Item -LiteralPath $temporary -Destination $Receipt -Force
}
function Test-NotificationProbe($Record,$Expected,[string]$Source,[string]$RunId,[string]$Attempt) {
 try {
  if($Record.schema -cne 'bez.windows.notification.probe.v1' -or $Record.sourceCommit -cne $Source -or $Record.runId -cne $RunId -or $Record.runAttempt -cne $Attempt){return $false}
  $p=$Record.probe
  foreach($name in @('windowCreated','windowDestroyed','classUnregistered','addAccepted','modifyAccepted','deleteAccepted')){
   if($p.$name -isnot [bool] -or -not $p.$name){return $false}
  }
  foreach($name in @('rectHresult','removedRectHresult')){
   if($p.$name -isnot [int] -and $p.$name -isnot [long]){return $false}
  }
  if($p.rectHresult -ne 0 -or $p.removedRectHresult -eq 0 -or $p.windowProcessId -ne $p.before.processId){return $false}
  foreach($context in @($p.before,$p.after)){
   if($context.station -cne 'WinSta0' -or $context.desktop -cne 'Default' -or $context.userInteractive -isnot [bool] -or -not $context.userInteractive){return $false}
   foreach($name in @('station','desktop','sessionId','shellProcessId')){
    if($context.$name -cne $Expected.$name){return $false}
   }
   if([int]$context.shellProcessId -le 0 -or [int]$context.processId -le 0){return $false}
  }
  return $true
 }catch{return $false}
}
function Invoke-NotificationProbe {
 $probeReceipt=$Receipt+'.notification-'+[Guid]::NewGuid().ToString('N')+'.json'
 $start=[Diagnostics.ProcessStartInfo]::new()
 $start.FileName=Join-Path $PSHOME 'pwsh.exe'
 $start.UseShellExecute=$false;$start.CreateNoWindow=$true
 $start.RedirectStandardInput=$true;$start.RedirectStandardOutput=$true;$start.RedirectStandardError=$true
 foreach($argument in @('-NoLogo','-NoProfile','-NonInteractive','-File',(Join-Path $PSScriptRoot 'windows-native-notification.ps1'),'-Receipt',$probeReceipt)){[void]$start.ArgumentList.Add($argument)}
 $process=[Diagnostics.Process]::new();$process.StartInfo=$start;$started=$false;$receiptRead=$false
 try {
  if(-not $process.Start()){throw 'Owned notification probe did not start'}
  $started=$true;$process.StandardInput.Close()
  $stdout=$process.StandardOutput.ReadToEndAsync();$stderr=$process.StandardError.ReadToEndAsync()
  if(-not $process.WaitForExit(10000)){throw 'Owned notification probe exceeded its 10-second budget'}
  if(-not $stdout.Wait(1000) -or -not $stderr.Wait(1000)){throw 'Owned notification probe retained output handles'}
  if($process.ExitCode -ne 0){throw ('Owned notification probe failed: '+$stderr.Result.Substring(0,[Math]::Min(2048,$stderr.Result.Length)))}
  $file=Get-Item -LiteralPath $probeReceipt
  if($file.PSIsContainer -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $file.Length -gt 16384){throw 'Invalid notification probe receipt'}
  $result=[IO.File]::ReadAllText($probeReceipt)|ConvertFrom-Json
  $receiptRead=$true
  return $result
 } finally {
  if($started -and -not $process.HasExited){$process.Kill($true);if(-not $process.WaitForExit(5000)){throw 'Owned notification probe survived cleanup'}}
  $process.Dispose()
  # Failed/unknown child evidence remains under the always-upload owned prefix.
  if($receiptRead -and (Test-Path -LiteralPath $probeReceipt)){Remove-Item -LiteralPath $probeReceipt -Force}
 }
}
function Get-DesktopEnvironment {
 if(-not ('BezNativeDesktopFixture' -as [type])){
  Add-Type -TypeDefinition @'
using System;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
public sealed class BezDesktopEnvironment {
 public int processId, sessionId, shellProcessId;
 public string station, desktop;
 public bool shellPresent, userInteractive;
}
public static class BezNativeDesktopFixture {
 [DllImport("user32.dll", CharSet=CharSet.Unicode)] static extern IntPtr FindWindowW(string c, string n);
 [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr h, out uint p);
 [DllImport("user32.dll")] static extern IntPtr GetProcessWindowStation();
 [DllImport("user32.dll")] static extern IntPtr GetThreadDesktop(uint t);
 [DllImport("kernel32.dll")] static extern uint GetCurrentThreadId();
 [DllImport("user32.dll", CharSet=CharSet.Unicode)] static extern bool GetUserObjectInformationW(IntPtr h, int i, StringBuilder b, int n, out int needed);
 static string Name(IntPtr h) { var b=new StringBuilder(256); int n; return GetUserObjectInformationW(h,2,b,512,out n)?b.ToString():"unavailable"; }
 public static BezDesktopEnvironment Observe() {
  var p=Process.GetCurrentProcess(); var h=FindWindowW("Shell_TrayWnd",null); uint shell=0;
  if(h!=IntPtr.Zero) GetWindowThreadProcessId(h,out shell);
  return new BezDesktopEnvironment {processId=p.Id,sessionId=p.SessionId,shellProcessId=(int)shell,
   shellPresent=h!=IntPtr.Zero,station=Name(GetProcessWindowStation()),desktop=Name(GetThreadDesktop(GetCurrentThreadId())),userInteractive=Environment.UserInteractive};
 }
}
'@
 }
 return [BezNativeDesktopFixture]::Observe()
}

if($env:GITHUB_ACTIONS -cne 'true'){throw 'The desktop fixture may run only in an isolated GitHub Actions runner'}
if($env:GITHUB_SHA -cnotmatch '^[0-9a-f]{40}$'){throw 'Desktop fixture requires an exact source identity'}
$binding=[ordered]@{sourceCommit=$env:GITHUB_SHA;runId=$env:GITHUB_RUN_ID;runAttempt=$env:GITHUB_RUN_ATTEMPT}
if($Action -eq 'Stop'){
 if(-not (Test-Path -LiteralPath $Receipt)){return}
 $record=Get-Content -LiteralPath $Receipt -Raw|ConvertFrom-Json
 if($record.schema -cne 'bez.windows.desktop.fixture.v1' -or $record.sourceCommit -cne $binding.sourceCommit -or $record.runId -cne $binding.runId -or $record.runAttempt -cne $binding.runAttempt){throw 'Desktop fixture receipt belongs to a different run'}
 Stop-OwnedDesktopProcess $record.ownedProcess
 $record.state='cleaned'
 $record.cleanupPassed=$true
 Write-DesktopReceipt $record
 return
}
if(Test-Path -LiteralPath $Receipt){throw 'Desktop fixture receipt already exists; preserve the recorded owner'}
$record=[ordered]@{schema='bez.windows.desktop.fixture.v1';sourceCommit=$binding.sourceCommit;runId=$binding.runId;runAttempt=$binding.runAttempt;state='starting';before=$null;after=$null;notificationProbe=$null;ownedProcess=$null;cleanupPassed=$false;error=$null}
$started=$null
try {
 $record.before=Get-DesktopEnvironment
 Write-DesktopReceipt $record
 if(-not $record.before.shellPresent){
  $explorer=Join-Path $env:SystemRoot 'explorer.exe'
  $started=Start-Process -FilePath $explorer -PassThru
  $record.ownedProcess=Get-DesktopProcessIdentity $started
  Write-DesktopReceipt $record
  $deadline=[DateTime]::UtcNow.AddSeconds(30)
  do {
   $record.after=Get-DesktopEnvironment
   if($record.after.shellPresent){break}
   Start-Sleep -Milliseconds 200
  } while([DateTime]::UtcNow -lt $deadline)
  if(-not $record.after.shellPresent){throw 'The runner did not provide a real Windows notification area'}
  if($record.after.shellProcessId -ne $record.ownedProcess.id){throw 'The new notification area belongs to an unverified process; preserving it'}
 } else {$record.after=$record.before}
 $shell=Get-Process -Id $record.after.shellProcessId
 try {if($shell.SessionId -ne $record.after.sessionId){throw 'Windows notification area belongs to another session'}} finally {$shell.Dispose()}
 $record.notificationProbe=Invoke-NotificationProbe
 Write-DesktopReceipt $record
 if(-not (Test-NotificationProbe $record.notificationProbe $record.after $binding.sourceCommit $binding.runId $binding.runAttempt)){
  throw ('Real notification-area add/GetRect/modify/delete failed: '+($record.notificationProbe|ConvertTo-Json -Depth 8 -Compress))
 }
 $record.state='ready'
 Write-DesktopReceipt $record
 Write-Host ('Native Windows desktop: '+($record.after|ConvertTo-Json -Compress))
} catch {
 $record.error=$_.Exception.Message
 $record.state='failed'
 try {Stop-OwnedDesktopProcess $record.ownedProcess;$record.cleanupPassed=$true} catch {$record.error+='; cleanup: '+$_.Exception.Message}
 Write-DesktopReceipt $record
 throw $record.error
} finally {if($null -ne $started){$started.Dispose()}}
