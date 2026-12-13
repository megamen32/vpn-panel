param([Parameter(Mandatory=$true)][string]$Receipt)
$ErrorActionPreference='Stop'

function Initialize-NotificationProbeType {
 if('BezNativeNotificationProbe' -as [type]){return}
 Add-Type -TypeDefinition @'
using System;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
public sealed class BezNotificationContext {
 public int processId,sessionId,shellProcessId;
 public string station,desktop;
 public bool userInteractive;
}
public sealed class BezNotificationProbeResult {
 public BezNotificationContext before,after;
 public bool windowCreated,windowDestroyed,classUnregistered,addAccepted,modifyAccepted,deleteAccepted;
 public uint addLastErrorRaw,modifyLastErrorRaw,deleteLastErrorRaw,windowProcessId;
 public int structureSize,rectHresult,removedRectHresult,left,top,right,bottom;
}
public static class BezNativeNotificationProbe {
 [StructLayout(LayoutKind.Sequential,CharSet=CharSet.Unicode)] struct WindowClass {
  public uint style; public IntPtr procedure; public int classExtra,windowExtra;
  public IntPtr instance,icon,cursor,background;
  [MarshalAs(UnmanagedType.LPWStr)] public string menuName,className;
 }
 [StructLayout(LayoutKind.Sequential,CharSet=CharSet.Unicode)] struct NotifyData {
  public uint size; public IntPtr window; public uint id,flags,callback; public IntPtr icon;
  [MarshalAs(UnmanagedType.ByValTStr,SizeConst=128)] public string tip;
  public uint state,stateMask;
  [MarshalAs(UnmanagedType.ByValTStr,SizeConst=256)] public string info;
  public uint version;
  [MarshalAs(UnmanagedType.ByValTStr,SizeConst=64)] public string infoTitle;
  public uint infoFlags; public Guid guid; public IntPtr balloonIcon;
 }
 [StructLayout(LayoutKind.Sequential)] struct IconIdentity {
  public uint size; public IntPtr window; public uint id; public Guid guid;
 }
 [StructLayout(LayoutKind.Sequential)] struct Rect { public int left,top,right,bottom; }
 [UnmanagedFunctionPointer(CallingConvention.Winapi)] delegate IntPtr Procedure(IntPtr h,uint m,UIntPtr w,IntPtr l);
 static readonly Procedure Dispatch = (h,m,w,l) => DefWindowProcW(h,m,w,l);
 [DllImport("user32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern ushort RegisterClassW(ref WindowClass c);
 [DllImport("user32.dll",CharSet=CharSet.Unicode)] static extern bool UnregisterClassW(string n,IntPtr i);
 [DllImport("user32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern IntPtr CreateWindowExW(uint e,string c,string t,uint s,int x,int y,int w,int h,IntPtr p,IntPtr m,IntPtr i,IntPtr a);
 [DllImport("user32.dll",CharSet=CharSet.Unicode)] static extern IntPtr DefWindowProcW(IntPtr h,uint m,UIntPtr w,IntPtr l);
 [DllImport("user32.dll")] static extern bool DestroyWindow(IntPtr h);
 [DllImport("user32.dll",CharSet=CharSet.Unicode)] static extern IntPtr LoadIconW(IntPtr i,IntPtr n);
 [DllImport("user32.dll",CharSet=CharSet.Unicode)] static extern IntPtr FindWindowW(string c,string n);
 [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr h,out uint p);
 [DllImport("user32.dll")] static extern IntPtr GetProcessWindowStation();
 [DllImport("user32.dll")] static extern IntPtr GetThreadDesktop(uint t);
 [DllImport("user32.dll",CharSet=CharSet.Unicode)] static extern bool GetUserObjectInformationW(IntPtr h,int i,StringBuilder b,int n,out int needed);
 [DllImport("kernel32.dll")] static extern uint GetCurrentThreadId();
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode)] static extern IntPtr GetModuleHandleW(string n);
 [DllImport("kernel32.dll")] static extern void SetLastError(uint e);
 [DllImport("shell32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern bool Shell_NotifyIconW(uint action,ref NotifyData n);
 [DllImport("shell32.dll")] static extern int Shell_NotifyIconGetRect(ref IconIdentity i,out Rect r);
 static string Name(IntPtr h) { var b=new StringBuilder(256);int n;return GetUserObjectInformationW(h,2,b,512,out n)?b.ToString():"unavailable"; }
 static BezNotificationContext Observe() {
  var p=Process.GetCurrentProcess();uint shell=0;var h=FindWindowW("Shell_TrayWnd",null);
  if(h!=IntPtr.Zero) GetWindowThreadProcessId(h,out shell);
  return new BezNotificationContext {processId=p.Id,sessionId=p.SessionId,shellProcessId=(int)shell,
   station=Name(GetProcessWindowStation()),desktop=Name(GetThreadDesktop(GetCurrentThreadId())),userInteractive=Environment.UserInteractive};
 }
 public static int[] Layout() { return new [] {Marshal.SizeOf(typeof(NotifyData)),Marshal.SizeOf(typeof(IconIdentity)),Marshal.SizeOf(typeof(WindowClass))}; }
 public static BezNotificationProbeResult Run() {
  var result=new BezNotificationProbeResult {before=Observe(),rectHresult=-1,removedRectHresult=-1};
  var instance=GetModuleHandleW(null);var className="BezOwnedNotificationProbe-"+Process.GetCurrentProcess().Id;
  var wc=new WindowClass {procedure=Marshal.GetFunctionPointerForDelegate(Dispatch),instance=instance,className=className};
  if(RegisterClassW(ref wc)==0) throw new InvalidOperationException("Owned notification window class registration failed: "+Marshal.GetLastWin32Error());
  IntPtr window=IntPtr.Zero;var data=new NotifyData();
  try {
   window=CreateWindowExW(0,className,"Bez owned notification probe",0,0,0,0,0,IntPtr.Zero,IntPtr.Zero,instance,IntPtr.Zero);
   if(window==IntPtr.Zero) throw new InvalidOperationException("Owned notification window creation failed: "+Marshal.GetLastWin32Error());
   result.windowCreated=true;uint owner;GetWindowThreadProcessId(window,out owner);result.windowProcessId=owner;
   data=new NotifyData {size=(uint)Marshal.SizeOf(typeof(NotifyData)),window=window,id=9137,flags=7,callback=0x8001,
    icon=LoadIconW(IntPtr.Zero,new IntPtr(32512)),tip="Bez native Windows acceptance",info="",infoTitle="",guid=Guid.Empty};
   if(data.icon==IntPtr.Zero) throw new InvalidOperationException("Windows shared application icon is absent");
   result.structureSize=(int)data.size;
   SetLastError(0);result.addAccepted=Shell_NotifyIconW(0,ref data);result.addLastErrorRaw=(uint)Marshal.GetLastWin32Error();
   var identity=new IconIdentity {size=(uint)Marshal.SizeOf(typeof(IconIdentity)),window=window,id=data.id,guid=Guid.Empty};
   Rect rectangle;result.rectHresult=Shell_NotifyIconGetRect(ref identity,out rectangle);
   result.left=rectangle.left;result.top=rectangle.top;result.right=rectangle.right;result.bottom=rectangle.bottom;
   SetLastError(0);result.modifyAccepted=Shell_NotifyIconW(1,ref data);result.modifyLastErrorRaw=(uint)Marshal.GetLastWin32Error();
  } finally {
   if(window!=IntPtr.Zero) {
    SetLastError(0);result.deleteAccepted=Shell_NotifyIconW(2,ref data);result.deleteLastErrorRaw=(uint)Marshal.GetLastWin32Error();
    var identity=new IconIdentity {size=(uint)Marshal.SizeOf(typeof(IconIdentity)),window=window,id=9137,guid=Guid.Empty};
    Rect rectangle;result.removedRectHresult=Shell_NotifyIconGetRect(ref identity,out rectangle);
    result.windowDestroyed=DestroyWindow(window);
   }
   result.classUnregistered=UnregisterClassW(className,instance);
   result.after=Observe();
  }
  return result;
 }
}
'@
}

if($env:GITHUB_ACTIONS -cne 'true' -or $env:RUNNER_ENVIRONMENT -cne 'github-hosted'){throw 'Notification probe requires a disposable GitHub-hosted runner'}
if($env:GITHUB_SHA -cnotmatch '^[0-9a-f]{40}$' -or (Test-Path -LiteralPath $Receipt)){throw 'Notification probe requires a fresh exact-source receipt'}
Initialize-NotificationProbeType
$value=[ordered]@{schema='bez.windows.notification.probe.v1';sourceCommit=$env:GITHUB_SHA;runId=$env:GITHUB_RUN_ID;runAttempt=$env:GITHUB_RUN_ATTEMPT;probe=[BezNativeNotificationProbe]::Run()}
$bytes=[Text.UTF8Encoding]::new($false).GetBytes(($value|ConvertTo-Json -Depth 8))
if($bytes.Length -gt 16384){throw 'Notification probe receipt exceeded its bound'}
$stream=[IO.File]::Open($Receipt,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
try{$stream.Write($bytes,0,$bytes.Length);$stream.Flush($true)}finally{$stream.Dispose()}
