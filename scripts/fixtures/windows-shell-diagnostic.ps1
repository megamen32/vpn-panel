param([switch]$DefinitionsOnly)

$ErrorActionPreference='Stop'

function Initialize-ShellDiagnostic {
 if('BezShellDiagnostic' -as [type]){return}
 Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;

public sealed class BezShellProcess {
 public uint id,sessionId,integrityRid,elevation,createdLow,createdHigh;
 public ushort processMachine,nativeMachine;
 public int openError,architectureError,tokenError;
 public string imageName,version;
}
public sealed class BezShellWindow {
 public long handle; public string className; public bool visible,minimized;
 public int left,top,right,bottom; public BezShellProcess process;
}
public sealed class BezShellContext {
 public string station,desktop,inputDesktop,processArchitecture,osArchitecture,osVersion;
 public int inputDesktopError,sessionState,sessionStateError;
 public BezShellProcess process,shell;
 public BezShellWindow foreground;
 public List<BezShellWindow> windows=new List<BezShellWindow>();
 public List<BezShellProcess> shellProcesses=new List<BezShellProcess>();
 public int enumeratedWindows; public bool windowsTruncated;
}
public static class BezShellDiagnostic {
 [StructLayout(LayoutKind.Sequential)] struct Rect { public int left,top,right,bottom; }
 [StructLayout(LayoutKind.Sequential)] struct Time { public uint low,high; }
 [StructLayout(LayoutKind.Sequential)] struct BitmapInfo {
  public uint size; public int width,height; public ushort planes,bits;
  public uint compression,imageSize; public int xPixels,yPixels; public uint used,important;
 }
 delegate bool EnumWindow(IntPtr window,IntPtr parameter);
 [DllImport("kernel32.dll")] static extern IntPtr GetCurrentProcess();
 [DllImport("kernel32.dll")] static extern uint GetCurrentProcessId();
 [DllImport("kernel32.dll")] static extern uint GetCurrentThreadId();
 [DllImport("kernel32.dll",SetLastError=true)] static extern IntPtr OpenProcess(uint a,bool i,uint p);
 [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool IsWow64Process2(IntPtr h,out ushort p,out ushort n);
 [DllImport("kernel32.dll")] static extern bool ProcessIdToSessionId(uint p,out uint s);
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode)] static extern bool QueryFullProcessImageNameW(IntPtr p,uint f,StringBuilder b,ref uint n);
 [DllImport("kernel32.dll")] static extern bool GetProcessTimes(IntPtr p,out Time c,out Time e,out Time k,out Time u);
 [DllImport("advapi32.dll",SetLastError=true)] static extern bool OpenProcessToken(IntPtr p,uint a,out IntPtr t);
 [DllImport("advapi32.dll",SetLastError=true)] static extern bool GetTokenInformation(IntPtr t,int c,IntPtr b,uint n,out uint r);
 [DllImport("advapi32.dll")] static extern IntPtr GetSidSubAuthorityCount(IntPtr s);
 [DllImport("advapi32.dll")] static extern IntPtr GetSidSubAuthority(IntPtr s,uint i);
 [DllImport("user32.dll")] static extern IntPtr GetProcessWindowStation();
 [DllImport("user32.dll")] static extern IntPtr GetThreadDesktop(uint t);
 [DllImport("user32.dll",SetLastError=true)] static extern IntPtr OpenInputDesktop(uint f,bool i,uint a);
 [DllImport("user32.dll")] static extern bool CloseDesktop(IntPtr d);
 [DllImport("user32.dll",CharSet=CharSet.Unicode)] static extern bool GetUserObjectInformationW(IntPtr h,int i,StringBuilder b,int n,out int r);
 [DllImport("user32.dll",CharSet=CharSet.Unicode)] static extern IntPtr FindWindowW(string c,string n);
 [DllImport("user32.dll")] static extern IntPtr GetForegroundWindow();
 [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr h,out uint p);
 [DllImport("user32.dll",CharSet=CharSet.Unicode)] static extern int GetClassNameW(IntPtr h,StringBuilder b,int n);
 [DllImport("user32.dll")] static extern bool GetWindowRect(IntPtr h,out Rect r);
 [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr h);
 [DllImport("user32.dll")] static extern bool IsIconic(IntPtr h);
 [DllImport("user32.dll")] static extern bool EnumWindows(EnumWindow callback,IntPtr p);
 [DllImport("wtsapi32.dll",SetLastError=true)] static extern bool WTSQuerySessionInformationW(IntPtr s,uint id,int c,out IntPtr b,out uint n);
 [DllImport("wtsapi32.dll")] static extern void WTSFreeMemory(IntPtr b);
 [DllImport("user32.dll")] static extern int GetSystemMetrics(int i);
 [DllImport("user32.dll")] static extern IntPtr GetDC(IntPtr w);
 [DllImport("user32.dll")] static extern int ReleaseDC(IntPtr w,IntPtr d);
 [DllImport("gdi32.dll")] static extern IntPtr CreateCompatibleDC(IntPtr d);
 [DllImport("gdi32.dll")] static extern bool DeleteDC(IntPtr d);
 [DllImport("gdi32.dll")] static extern IntPtr CreateDIBSection(IntPtr d,ref BitmapInfo i,uint u,out IntPtr b,IntPtr s,uint o);
 [DllImport("gdi32.dll")] static extern IntPtr SelectObject(IntPtr d,IntPtr o);
 [DllImport("gdi32.dll")] static extern bool DeleteObject(IntPtr o);
 [DllImport("gdi32.dll")] static extern int SetStretchBltMode(IntPtr d,int m);
 [DllImport("gdi32.dll")] static extern bool StretchBlt(IntPtr d,int x,int y,int w,int h,IntPtr s,int sx,int sy,int sw,int sh,uint r);
 [DllImport("gdi32.dll")] static extern bool GdiFlush();
 static string Name(IntPtr h) { var b=new StringBuilder(128);int n;return GetUserObjectInformationW(h,2,b,256,out n)?b.ToString():"unavailable"; }
 public static BezShellProcess Process(uint id) {
  var v=new BezShellProcess {id=id}; uint session;
  if(ProcessIdToSessionId(id,out session))v.sessionId=session;
  var h=OpenProcess(0x1000,false,id);if(h==IntPtr.Zero){v.openError=Marshal.GetLastWin32Error();return v;}
  try {
   if(!IsWow64Process2(h,out v.processMachine,out v.nativeMachine))v.architectureError=Marshal.GetLastWin32Error();
   var b=new StringBuilder(32768);uint n=(uint)b.Capacity;
   if(QueryFullProcessImageNameW(h,0,b,ref n)){
    v.imageName=Path.GetFileName(b.ToString());
    try {v.version=FileVersionInfo.GetVersionInfo(b.ToString()).FileVersion;}catch{}
   }
   Time c,e,k,u;if(GetProcessTimes(h,out c,out e,out k,out u)){v.createdLow=c.low;v.createdHigh=c.high;}
   IntPtr token;
   if(!OpenProcessToken(h,8,out token)){v.tokenError=Marshal.GetLastWin32Error();return v;}
   try {
    uint size;GetTokenInformation(token,25,IntPtr.Zero,0,out size);
    if(size>0 && size<=4096){var buffer=Marshal.AllocHGlobal((int)size);try{
     if(GetTokenInformation(token,25,buffer,size,out size)){
      var sid=Marshal.ReadIntPtr(buffer);int count=Marshal.ReadByte(GetSidSubAuthorityCount(sid));
      if(count>0 && count<=15)v.integrityRid=(uint)Marshal.ReadInt32(GetSidSubAuthority(sid,(uint)(count-1)));
     }else v.tokenError=Marshal.GetLastWin32Error();
    }finally{Marshal.FreeHGlobal(buffer);}}else v.tokenError=Marshal.GetLastWin32Error();
    var elevation=Marshal.AllocHGlobal(4);try{
     if(GetTokenInformation(token,20,elevation,4,out size))v.elevation=(uint)Marshal.ReadInt32(elevation);
     else v.tokenError=Marshal.GetLastWin32Error();
    }finally{Marshal.FreeHGlobal(elevation);}
   }finally{CloseHandle(token);}
  }finally{CloseHandle(h);}
  return v;
 }
 static BezShellWindow Window(IntPtr window) {
  if(window==IntPtr.Zero)return null;
  uint pid;GetWindowThreadProcessId(window,out pid);Rect rectangle;GetWindowRect(window,out rectangle);
  var name=new StringBuilder(128);GetClassNameW(window,name,name.Capacity);
  return new BezShellWindow {handle=window.ToInt64(),className=name.ToString(),visible=IsWindowVisible(window),minimized=IsIconic(window),
   left=rectangle.left,top=rectangle.top,right=rectangle.right,bottom=rectangle.bottom,process=Process(pid)};
 }
 public static BezShellContext Observe() {
  var c=new BezShellContext {station=Name(GetProcessWindowStation()),desktop=Name(GetThreadDesktop(GetCurrentThreadId())),
   process=Process(GetCurrentProcessId()),processArchitecture=RuntimeInformation.ProcessArchitecture.ToString(),
   osArchitecture=RuntimeInformation.OSArchitecture.ToString(),osVersion=Environment.OSVersion.Version.ToString(),sessionState=-1};
  var input=OpenInputDesktop(0,false,1);
  if(input==IntPtr.Zero){c.inputDesktop="unavailable";c.inputDesktopError=Marshal.GetLastWin32Error();}
  else {try{c.inputDesktop=Name(input);}finally{CloseDesktop(input);}}
  uint shell;GetWindowThreadProcessId(FindWindowW("Shell_TrayWnd",null),out shell);c.shell=Process(shell);
  IntPtr state;uint bytes;
  if(WTSQuerySessionInformationW(IntPtr.Zero,c.process.sessionId,8,out state,out bytes)){
   try{if(bytes>=4)c.sessionState=Marshal.ReadInt32(state);}finally{WTSFreeMemory(state);}
  }else c.sessionStateError=Marshal.GetLastWin32Error();
  c.foreground=Window(GetForegroundWindow());
  EnumWindow callback=(window,parameter)=>{
   if(++c.enumeratedWindows>512 || c.windows.Count>=64){c.windowsTruncated=true;return false;}
   if(IsWindowVisible(window))c.windows.Add(Window(window));return true;
  };
  EnumWindows(callback,IntPtr.Zero);GC.KeepAlive(callback);
  foreach(var name in new[]{"explorer","ShellExperienceHost","StartMenuExperienceHost","UserOOBEBroker","WWAHost","CloudExperienceHost","SystemSettings"}){
   foreach(var process in System.Diagnostics.Process.GetProcessesByName(name)){
    using(process){try{if(process.SessionId==c.process.sessionId && c.shellProcesses.Count<32)c.shellProcesses.Add(Process((uint)process.Id));}catch{}}
   }
  }
  return c;
 }
 public static void Screenshot(string path) {
  // Read only the ordinary desktop of this disposable runner. Never switch to
  // or capture a secure/logon desktop. Output is a bounded 32-bit BMP.
  if(Name(GetProcessWindowStation())!="WinSta0" || Name(GetThreadDesktop(GetCurrentThreadId()))!="Default")throw new InvalidOperationException("ordinary desktop required");
  var input=OpenInputDesktop(0,false,1);
  if(input==IntPtr.Zero)throw new InvalidOperationException("input desktop unavailable");
  try{if(Name(input)!="Default")throw new InvalidOperationException("secure desktop is excluded");}finally{CloseDesktop(input);}
  int x=GetSystemMetrics(76),y=GetSystemMetrics(77),sw=GetSystemMetrics(78),sh=GetSystemMetrics(79);
  if(sw<=0 || sh<=0 || sw>16384 || sh>16384)throw new InvalidOperationException("invalid desktop dimensions");
  double scale=Math.Min(1.0,Math.Min(1600.0/sw,900.0/sh));int width=Math.Max(1,(int)(sw*scale)),height=Math.Max(1,(int)(sh*scale));
  uint size=(uint)(width*height*4);var info=new BitmapInfo {size=40,width=width,height=-height,planes=1,bits=32,imageSize=size};
  var screen=GetDC(IntPtr.Zero);if(screen==IntPtr.Zero)throw new InvalidOperationException("screen DC unavailable");
  IntPtr memory=IntPtr.Zero,bitmap=IntPtr.Zero,previous=IntPtr.Zero;
  try{
   memory=CreateCompatibleDC(screen);if(memory==IntPtr.Zero)throw new InvalidOperationException("memory DC unavailable");
   IntPtr pixels;bitmap=CreateDIBSection(screen,ref info,0,out pixels,IntPtr.Zero,0);
   if(bitmap==IntPtr.Zero || pixels==IntPtr.Zero)throw new InvalidOperationException("desktop bitmap unavailable");
   previous=SelectObject(memory,bitmap);SetStretchBltMode(memory,4);
   if(!StretchBlt(memory,0,0,width,height,screen,x,y,sw,sh,0x40CC0020))throw new InvalidOperationException("desktop capture failed");
   GdiFlush();var raw=new byte[size];Marshal.Copy(pixels,raw,0,raw.Length);
   using(var stream=new FileStream(path,FileMode.CreateNew,FileAccess.Write,FileShare.None))using(var writer=new BinaryWriter(stream)){
    writer.Write((ushort)0x4d42);writer.Write(54+size);writer.Write(0u);writer.Write(54u);writer.Write(40u);
    writer.Write(width);writer.Write(-height);writer.Write((ushort)1);writer.Write((ushort)32);writer.Write(0u);writer.Write(size);
    writer.Write(0);writer.Write(0);writer.Write(0u);writer.Write(0u);writer.Write(raw);writer.Flush();stream.Flush(true);
   }
  }finally{if(previous!=IntPtr.Zero)SelectObject(memory,previous);if(bitmap!=IntPtr.Zero)DeleteObject(bitmap);if(memory!=IntPtr.Zero)DeleteDC(memory);ReleaseDC(IntPtr.Zero,screen);}
 }
}
'@
}

if($DefinitionsOnly){return}

if(-not $IsWindows -or $env:GITHUB_ACTIONS -cne 'true' -or $env:RUNNER_ENVIRONMENT -cne 'github-hosted' -or $env:GITHUB_REPOSITORY -cne 'megamen32/vpn-panel'){
 throw 'This diagnostic is restricted to the disposable public GitHub-hosted runner'
}
if($env:GITHUB_SHA -cnotmatch '^[0-9a-f]{40}$'){throw 'Exact diagnostic source identity is required'}
$fixtures=[ordered]@{
 'windows-native-desktop.ps1'='cf94a0930e696b8051fad5889e44c0904598504b02b5d0dbe0cfac896e64d93f'
 'windows-native-notification.ps1'='a10274b50e4661f021284e049fe398fa892b634ba1a7186bd77b5e23efbeb4e1'
}
foreach($name in $fixtures.Keys){
 if((Get-FileHash -LiteralPath (Join-Path $PSScriptRoot $name) -Algorithm SHA256).Hash.ToLowerInvariant() -cne $fixtures[$name]){throw 'The audited independent Shell fixture changed'}
}
$directory=Join-Path $env:RUNNER_TEMP 'bez-shell-diagnostic'
if(Test-Path -LiteralPath $directory){throw 'Preserve the existing diagnostic evidence directory'}
[void][IO.Directory]::CreateDirectory($directory)
$receipt=Join-Path $directory 'desktop-fixture.json'
$report=[ordered]@{schema='bez.windows.shell.diagnostic.v1';diagnosticSourceCommit=$env:GITHUB_SHA;fixtureSourceCommit='22e80881f7a73a28d3769ba6fb80fe1d50bdb148';fixtureSha256=$fixtures;runId=$env:GITHUB_RUN_ID;runAttempt=$env:GITHUB_RUN_ATTEMPT;releaseAcceptance=$false;gatePassed=$false;cleanupPassed=$false;before=$null;after=$null;screenshots=@();errors=@()}
function Write-ShellReport {
 $bytes=[Text.UTF8Encoding]::new($false).GetBytes(($report|ConvertTo-Json -Depth 14))
 if($bytes.Length -gt 131072){throw 'Diagnostic metadata exceeded its fixed bound'}
 [IO.File]::WriteAllBytes((Join-Path $directory 'shell-diagnostic.json'),$bytes)
}
function Save-ShellObservation([ValidateSet('before','after')][string]$Phase){
 try{$report[$Phase]=[BezShellDiagnostic]::Observe()}catch{$report.errors+=@{phase=$Phase;operation='observe';exceptionType=$_.Exception.GetType().FullName;hresult=$_.Exception.HResult}}
 try{
  $name='desktop-'+$Phase+'.bmp';[BezShellDiagnostic]::Screenshot((Join-Path $directory $name))
  $report.screenshots+=@{phase=$Phase;file=$name;sha256=(Get-FileHash -LiteralPath (Join-Path $directory $name) -Algorithm SHA256).Hash.ToLowerInvariant()}
 }catch{$report.errors+=@{phase=$Phase;operation='screenshot';exceptionType=$_.Exception.GetType().FullName;hresult=$_.Exception.HResult}}
 Write-ShellReport
}
Initialize-ShellDiagnostic
Save-ShellObservation 'before'
try{
 & (Join-Path $PSScriptRoot 'windows-native-desktop.ps1') -Action Start -Receipt $receipt
 $report.gatePassed=$true
}catch{$report.errors+=@{phase='gate';operation='frozen-independent-probe';exceptionType=$_.Exception.GetType().FullName;hresult=$_.Exception.HResult}}
finally{
 Save-ShellObservation 'after'
 try{
  & (Join-Path $PSScriptRoot 'windows-native-desktop.ps1') -Action Stop -Receipt $receipt
  $report.cleanupPassed=$true
 }catch{$report.errors+=@{phase='cleanup';operation='owned-desktop-fixture';exceptionType=$_.Exception.GetType().FullName;hresult=$_.Exception.HResult}}
 Write-ShellReport
}
if(-not $report.gatePassed -or -not $report.cleanupPassed){throw 'Independent Shell diagnostic failed; preserved evidence is not release acceptance'}
