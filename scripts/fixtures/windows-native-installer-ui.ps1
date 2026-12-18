param(
 [Parameter(Mandatory=$true)][string]$Installer,
 [Parameter(Mandatory=$true)][string]$Receipt,
 [Parameter(Mandatory=$true)][string]$WindowTitle,
 [Parameter(Mandatory=$true)][string]$ButtonText
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
if(-not $IsWindows -or $env:GITHUB_ACTIONS -cne 'true' -or $env:RUNNER_ENVIRONMENT -cne 'github-hosted'){throw 'Installer UI acceptance requires a disposable GitHub-hosted Windows runner'}
Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;
public static class BezInstallerUi {
 public delegate bool Callback(IntPtr window, IntPtr parameter);
 [DllImport("user32.dll")] static extern bool EnumWindows(Callback callback, IntPtr parameter);
 [DllImport("user32.dll")] static extern bool EnumChildWindows(IntPtr window, Callback callback, IntPtr parameter);
 [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr window, out uint pid);
 [DllImport("user32.dll",CharSet=CharSet.Unicode)] static extern int GetWindowText(IntPtr window, StringBuilder text, int count);
 [DllImport("user32.dll",CharSet=CharSet.Unicode)] static extern int GetClassName(IntPtr window, StringBuilder text, int count);
 [DllImport("user32.dll")] static extern bool IsWindowEnabled(IntPtr window);
 [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr window);
 [DllImport("user32.dll",SetLastError=true)] static extern bool PostMessage(IntPtr window, uint message, IntPtr wParam, IntPtr lParam);
 [DllImport("kernel32.dll")] static extern uint GetCurrentThreadId();
 [DllImport("user32.dll",SetLastError=true)] static extern bool AttachThreadInput(uint from,uint to,bool attach);
 [DllImport("user32.dll")] static extern IntPtr SetActiveWindow(IntPtr window);
 [DllImport("user32.dll")] static extern IntPtr GetActiveWindow();
 [DllImport("user32.dll")] static extern bool SetForegroundWindow(IntPtr window);
 [DllImport("user32.dll")] static extern bool IsChild(IntPtr parent,IntPtr child);
 [StructLayout(LayoutKind.Sequential)] struct Message {public IntPtr Window;public uint Id;public UIntPtr WParam;public IntPtr LParam;public uint Time;public int X;public int Y;public uint Private;}
 [DllImport("user32.dll",CharSet=CharSet.Unicode)] static extern bool PeekMessage(out Message message,IntPtr window,uint first,uint last,uint remove);
 public sealed class Candidate {public IntPtr Dialog; public IntPtr Button; public int Pid; public int EditCount; public bool EditsDisabled=true; public int ButtonCount;}
 static string Text(IntPtr window) {var text=new StringBuilder(2048);GetWindowText(window,text,text.Capacity);return text.ToString();}
 static string Class(IntPtr window) {var text=new StringBuilder(256);GetClassName(window,text,text.Capacity);return text.ToString();}
 public static Candidate[] Find(int[] pids,string title,string buttonText) {
  var owners=new HashSet<int>(pids);var results=new List<Candidate>();
  EnumWindows((window,unused)=>{
   uint pid;GetWindowThreadProcessId(window,out pid);
   if(!owners.Contains((int)pid)||!IsWindowVisible(window)||Text(window)!=title)return true;
   var candidate=new Candidate{Dialog=window,Pid=(int)pid};
   EnumChildWindows(window,(child,ignored)=>{
    var type=Class(child);
    if(type.StartsWith("WindowsForms10.EDIT",StringComparison.Ordinal)){candidate.EditCount++;candidate.EditsDisabled&=!IsWindowEnabled(child);}
    if(type.StartsWith("WindowsForms10.BUTTON",StringComparison.Ordinal)&&Text(child)==buttonText&&IsWindowEnabled(child)){candidate.Button=child;candidate.ButtonCount++;}
    return true;
   },IntPtr.Zero);
   if(candidate.ButtonCount>0)results.Add(candidate);
   return true;
  },IntPtr.Zero);
  return results.ToArray();
 }
 public sealed class State {public int Pid;public bool Exists;public bool Visible;public bool ButtonEnabled;public int EditCount;public int EnabledEditCount;public string[] Labels=new string[0];}
 public static bool ClickPosted {get;private set;}
 public static State Observe(Candidate candidate) {
  var state=new State{Pid=candidate.Pid};uint dialogPid,buttonPid;
  if(GetWindowThreadProcessId(candidate.Dialog,out dialogPid)==0||dialogPid!=(uint)candidate.Pid||GetWindowThreadProcessId(candidate.Button,out buttonPid)==0||buttonPid!=dialogPid||!IsChild(candidate.Dialog,candidate.Button))return state;
  state.Exists=true;state.Visible=IsWindowVisible(candidate.Dialog);state.ButtonEnabled=IsWindowEnabled(candidate.Button);
  var labels=new List<string>();
  EnumChildWindows(candidate.Dialog,(child,ignored)=>{
   var type=Class(child);
   // Observe only enabled state for credentials; never retrieve EDIT text.
   if(type.StartsWith("WindowsForms10.EDIT",StringComparison.Ordinal)){state.EditCount++;if(IsWindowEnabled(child))state.EnabledEditCount++;}
   if(type.StartsWith("WindowsForms10.STATIC",StringComparison.Ordinal))labels.Add(Text(child));
   return true;
  },IntPtr.Zero);
  state.Labels=labels.ToArray();return state;
 }
 public static State Click(Candidate candidate,DateTime deadline) {
  uint dialogPid,buttonPid;uint target=GetWindowThreadProcessId(candidate.Dialog,out dialogPid);
  GetWindowThreadProcessId(candidate.Button,out buttonPid);
  if(dialogPid!=(uint)candidate.Pid||buttonPid!=dialogPid||!IsChild(candidate.Dialog,candidate.Button)||!IsWindowVisible(candidate.Dialog)||!IsWindowEnabled(candidate.Button))throw new InvalidOperationException("Owned installer window changed before click");
  // PostMessage confirms queuing only. Keep the owned dialog active until its
  // handler changes controls, or at most five seconds within the original
  // process deadline. Always detach and never retry the actual Install click.
  // The outer worker still has a hard timeout if a window manager call stalls.
  Message message;PeekMessage(out message,IntPtr.Zero,0,0,0);
  uint current=GetCurrentThreadId();bool attached=false;
  try {
   if(current!=target){if(!AttachThreadInput(current,target,true))throw new System.ComponentModel.Win32Exception();attached=true;}
   SetForegroundWindow(candidate.Dialog);SetActiveWindow(candidate.Dialog);
   if(GetActiveWindow()!=candidate.Dialog)throw new InvalidOperationException("Owned installer dialog could not be activated");
   if(DateTime.UtcNow>=deadline)throw new TimeoutException("The actual NSIS/WinForms installer exceeded its time budget before the Install click");
   if(!PostMessage(candidate.Button,0x00F5,IntPtr.Zero,IntPtr.Zero))throw new System.ComponentModel.Win32Exception();
   ClickPosted=true;
   DateTime acknowledgementDeadline=DateTime.UtcNow.AddSeconds(5);if(acknowledgementDeadline>deadline)acknowledgementDeadline=deadline;
   State observed;
   do {
    PeekMessage(out message,IntPtr.Zero,0,0,0);observed=Observe(candidate);
    if(!observed.Exists||!observed.ButtonEnabled||observed.EnabledEditCount>0)return observed;
    System.Threading.Thread.Sleep(20);
   }while(DateTime.UtcNow<acknowledgementDeadline);
   return observed;
  }finally{if(attached&&!AttachThreadInput(current,target,false))throw new System.ComponentModel.Win32Exception();}
 }
}
'@
. (Join-Path $PSScriptRoot 'windows-installer-browser-ownership.ps1')
$ownedBrowsers=@{}
$browserNames=@('msedge.exe','chrome.exe','firefox.exe','iexplore.exe')
$priorBrowsers=@(Get-CimInstance Win32_Process | Where-Object {$_.Name -in $browserNames})
if($priorBrowsers.Count){throw 'An existing browser session prevents isolated installer UI acceptance'}
$started=[DateTime]::UtcNow
$session=[Diagnostics.Process]::GetCurrentProcess().SessionId
$process=[Diagnostics.Process]::new()
$process.StartInfo=[Diagnostics.ProcessStartInfo]::new()
$process.StartInfo.FileName=$Installer
$process.StartInfo.UseShellExecute=$false
$process.StartInfo.CreateNoWindow=$true
$seenInstallerPids=[Collections.Generic.HashSet[int]]::new()
$result=[ordered]@{ownedInstallerProcessesStopped=$false;activationAccepted=$false;installButtonQueued=$false;installButtonClicked=$false;handlerActivityObserved=$false;handlerReturnedToCredentials=$false;lastUiState=$null;uiTransitions=@();installerExitCode=$null;ownedBrowserProcessesStopped=$false;passed=$false}
$errors=[Collections.Generic.List[string]]::new()
$windowToObserve=$null;$script:lastUiSignature=$null
function Record-InstallerUiState($State) {
 $signature=$State|ConvertTo-Json -Depth 4 -Compress
 if($signature -cne $script:lastUiSignature){
  if($result.uiTransitions.Count -lt 16){$result.uiTransitions+= [ordered]@{elapsedSeconds=[Math]::Round(([DateTime]::UtcNow-$started).TotalSeconds,3);state=$State}}
  $script:lastUiSignature=$signature
 }
 $result.lastUiState=$State
 if($result.installButtonQueued -and $State.Exists -and $State.EditCount -eq 2){
  if(-not $State.ButtonEnabled -or $State.EnabledEditCount -eq 2){$result.handlerActivityObserved=$true;$result.installButtonClicked=$true}
  if($State.EnabledEditCount -eq 2){$result.handlerReturnedToCredentials=$true;throw 'The actual installer returned to credential entry after the Install click'}
 }
}
try {
 if(-not $process.Start()){throw 'The actual NSIS executable did not start'}
 $installerBorn=$process.StartTime.ToUniversalTime()
 [void]$seenInstallerPids.Add($process.Id)
 $deadline=[DateTime]::UtcNow.AddSeconds(150)
 do {
  if($process.HasExited){break}
  $rows=@(Get-CimInstance Win32_Process)
  $owned=[Collections.Generic.HashSet[int]]::new();[void]$owned.Add($process.Id)
  do {
   $changed=$false
   foreach($row in $rows){
    if($owned.Contains([int]$row.ParentProcessId) -and $row.SessionId -eq $session -and $row.CreationDate.ToUniversalTime() -ge $started){
     if($owned.Add([int]$row.ProcessId)){$changed=$true}
    }
   }
  }while($changed)
  $confirmedInstaller=@($rows | Where-Object {$_.ProcessId -eq $process.Id -and [Math]::Abs(($_.CreationDate.ToUniversalTime()-$installerBorn).TotalMilliseconds) -lt 1})
  Update-InstallerBrowserOwnership $rows $ownedBrowsers $started $session $browserNames ([int[]]@($confirmedInstaller | ForEach-Object {$_.ProcessId}))
  foreach($row in $rows){if($owned.Contains([int]$row.ProcessId) -and $row.Name -ieq 'powershell.exe'){[void]$seenInstallerPids.Add([int]$row.ProcessId)}}
  if(-not $result.installButtonQueued){
   $windows=@([BezInstallerUi]::Find([int[]]@($owned),$WindowTitle,$ButtonText))
   if($windows.Count -gt 1){throw 'More than one owned installer window matched'}
   if($windows.Count -eq 1){
    $window=$windows[0]
    if($window.ButtonCount -ne 1 -or $window.EditCount -ne 2 -or -not $window.EditsDisabled){throw 'The real installer did not accept the activation sidecar'}
    $result.activationAccepted=$true;$windowToObserve=$window
    Record-InstallerUiState ([BezInstallerUi]::Observe($window))
    $state=[BezInstallerUi]::Click($window,$deadline)
    $result.installButtonQueued=[BezInstallerUi]::ClickPosted
    Record-InstallerUiState $state
   }
  }
  if($windowToObserve){Record-InstallerUiState ([BezInstallerUi]::Observe($windowToObserve))}
  if([DateTime]::UtcNow -gt $deadline){throw 'The actual NSIS/WinForms installer exceeded its time budget'}
  Start-Sleep -Milliseconds 250
 }while($true)
 $result.installerExitCode=$process.ExitCode
 # A fast successful handler can close the form between state observations.
 if($result.installButtonQueued -and $process.ExitCode -eq 0){$result.installButtonClicked=$true}
 if(-not $result.installButtonClicked -or $process.ExitCode -ne 0){throw 'The actual NSIS installer did not finish successfully after the owned Install click'}
}catch{$errors.Add($_.Exception.Message)}finally{
 $result.installButtonQueued=[BezInstallerUi]::ClickPosted
 try {
  if($process.Id -and -not $process.HasExited){$process.Kill($true);if(-not $process.WaitForExit(5000)){throw 'Installer process tree survived cleanup'}}
  foreach($ownedId in $seenInstallerPids){
   $remaining=Get-Process -Id $ownedId -ErrorAction SilentlyContinue
   if($remaining -and $remaining.StartTime.ToUniversalTime() -ge $started){throw 'An owned installer or PowerShell child survived cleanup'}
  }
  $result.ownedInstallerProcessesStopped=$true
 }catch{$errors.Add('Installer cleanup: '+$_.Exception.Message)}
 try {
  # Keep the original isolation failure for unknown browsers; do not kill them.
  Start-Sleep -Milliseconds 750
  $cleanupDeadline=[DateTime]::UtcNow.AddSeconds(8)
  do {
   $rows=@(Get-CimInstance Win32_Process)
   Update-InstallerBrowserOwnership $rows $ownedBrowsers $started $session $browserNames
   $remaining=@($rows | Where-Object {$_.Name -in $browserNames -and $_.SessionId -eq $session -and $_.CreationDate.ToUniversalTime() -ge $started})
   foreach($row in $remaining){
    $id=[int]$row.ProcessId
    $born=$row.CreationDate.ToUniversalTime()
    if(-not $ownedBrowsers.ContainsKey($id) -or $ownedBrowsers[$id] -ne $born){continue}
    $browser=Get-Process -Id $id -ErrorAction SilentlyContinue
    if(-not $browser){continue}
    try {
     if(-not $browser.HasExited -and [Math]::Abs(($browser.StartTime.ToUniversalTime()-$born).TotalMilliseconds) -lt 1){
      $browser.Kill()
     }
    }catch [InvalidOperationException] {if(-not $browser.HasExited){throw}}
    finally {$browser.Dispose()}
   }
   if(-not $remaining.Count){break}
   Start-Sleep -Milliseconds 250
  }while([DateTime]::UtcNow -lt $cleanupDeadline)
  if($remaining.Count){throw 'New browser processes could not be attributed to and cleaned with the installer URL or its verified descendants'}
  $result.ownedBrowserProcessesStopped=$true
 }catch{$errors.Add('Browser cleanup: '+$_.Exception.Message)}
 $process.Dispose()
 $result.passed=$errors.Count -eq 0;$result.errors=$errors.ToArray()
 [IO.File]::WriteAllText($Receipt,($result|ConvertTo-Json -Depth 8),[Text.UTF8Encoding]::new($false))
}
if($errors.Count){throw ($errors -join '; ')}
