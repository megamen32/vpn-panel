/** Windows per-user proxy ownership, including native PAC/WPAD flags. */
export function windowsProxyNativePowerShell(): string {
  return String.raw`
function Initialize-BezWinInetNative {
  if ('BezWinInetOptions' -as [type]) {return}
  Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
public sealed class BezProxyOptions {
  public int Flags;
  public string ProxyServer;
  public string ProxyOverride;
  public string AutoConfigURL;
}
public static class BezWinInetOptions {
  [StructLayout(LayoutKind.Sequential)]
  struct List {public uint Size;public IntPtr Connection;public uint Count;public uint Error;public IntPtr Options;}
  [DllImport("wininet.dll",EntryPoint="InternetQueryOptionW",SetLastError=true)]
  static extern bool Query(IntPtr handle,uint option,ref List buffer,ref uint length);
  [DllImport("wininet.dll",EntryPoint="InternetSetOptionW",SetLastError=true)]
  static extern bool Set(IntPtr handle,uint option,ref List buffer,uint length);
  [DllImport("wininet.dll",EntryPoint="InternetSetOptionW",SetLastError=true)]
  static extern bool Refresh(IntPtr handle,uint option,IntPtr buffer,uint length);
  [DllImport("kernel32.dll")]static extern IntPtr GlobalFree(IntPtr memory);
  static readonly int Stride=IntPtr.Size==8?16:12;
  static readonly int ValueOffset=IntPtr.Size==8?8:4;
  static IntPtr Value(IntPtr array,int index){return IntPtr.Add(array,index*Stride+ValueOffset);}
  static List Allocate(uint flagId) {
    var list=new List {Size=(uint)Marshal.SizeOf(typeof(List)),Connection=IntPtr.Zero,Count=4};
    list.Options=Marshal.AllocHGlobal(Stride*4);
    Marshal.Copy(new byte[Stride*4],0,list.Options,Stride*4);
    for(int i=0;i<4;i++)Marshal.WriteInt32(list.Options,i*Stride,i==0?(int)flagId:i+1);
    return list;
  }
  static string StringAt(IntPtr array,int index){var p=Marshal.ReadIntPtr(Value(array,index));return p==IntPtr.Zero?"":Marshal.PtrToStringUni(p);}
  static BezProxyOptions Read(uint flagId) {
    var list=Allocate(flagId);
    try {
      uint size=list.Size;
      if(!Query(IntPtr.Zero,75,ref list,ref size))throw new Win32Exception(Marshal.GetLastWin32Error());
      return new BezProxyOptions {Flags=Marshal.ReadInt32(Value(list.Options,0)),ProxyServer=StringAt(list.Options,1),ProxyOverride=StringAt(list.Options,2),AutoConfigURL=StringAt(list.Options,3)};
    } finally {
      for(int i=1;i<4;i++){var p=Marshal.ReadIntPtr(Value(list.Options,i));if(p!=IntPtr.Zero)GlobalFree(p);}
      Marshal.FreeHGlobal(list.Options);
    }
  }
  public static BezProxyOptions Get(){try{return Read(10);}catch(Win32Exception){return Read(1);}}
  public static void Apply(int flags,string server,string bypass,string pac) {
    var list=Allocate(1);
    try {
      Marshal.WriteInt32(Value(list.Options,0),flags);
      var strings=new[]{server??"",bypass??"",pac??""};
      for(int i=1;i<4;i++)Marshal.WriteIntPtr(Value(list.Options,i),Marshal.StringToHGlobalUni(strings[i-1]));
      if(!Set(IntPtr.Zero,75,ref list,list.Size))throw new Win32Exception(Marshal.GetLastWin32Error());
      if(!Refresh(IntPtr.Zero,39,IntPtr.Zero,0)||!Refresh(IntPtr.Zero,37,IntPtr.Zero,0))throw new Win32Exception(Marshal.GetLastWin32Error());
    } finally {
      for(int i=1;i<4;i++){var p=Marshal.ReadIntPtr(Value(list.Options,i));if(p!=IntPtr.Zero)Marshal.FreeHGlobal(p);}
      Marshal.FreeHGlobal(list.Options);
    }
  }
}
'@
}
function Get-BezNativeProxySnapshot {
  Initialize-BezWinInetNative
  $current=[BezWinInetOptions]::Get()
  return [ordered]@{
    Flags=[int]$current.Flags;ProxyEnable=[int](($current.Flags -band 2) -ne 0)
    ProxyServer=[string]$current.ProxyServer;ProxyOverride=[string]$current.ProxyOverride;AutoConfigURL=[string]$current.AutoConfigURL
  }
}
function Set-BezNativeProxySnapshot($Value) {
  Initialize-BezWinInetNative
  $flags=if ($null -ne $Value.Flags) {[int]$Value.Flags} else {
    $old=Get-BezNativeProxySnapshot
    ([int]$old.Flags -band (-8)) -bor 1 -bor $(if ($Value.ProxyEnable) {2} else {0}) -bor $(if ($Value.AutoConfigURL) {4} else {0})
  }
  [BezWinInetOptions]::Apply($flags,[string]$Value.ProxyServer,[string]$Value.ProxyOverride,[string]$Value.AutoConfigURL)
}
function Get-BezProxyTransitionTarget($Current,[string]$Mode,$Ports) {
  if ($Mode -notin @('global','direct')) {throw 'Unsupported proxy transition'}
  $flags=([int]$Current.Flags -band (-16)) -bor $(if ($Mode -eq 'global') {3} else {1})
  return [ordered]@{
    Flags=$flags;ProxyEnable=$(if ($Mode -eq 'global') {1} else {0})
    ProxyServer=$(if ($Mode -eq 'global') {Get-BezProxyServer $Ports} else {[string]$Current.ProxyServer})
    ProxyOverride=$(if ($Current.ProxyOverride) {[string]$Current.ProxyOverride} else {'localhost;127.*;<local>'})
    AutoConfigURL=''
  }
}
function Test-BezProxyPartialTransition($Current,$Before,$Target) {
  foreach ($name in @('Flags','ProxyEnable','ProxyServer','ProxyOverride','AutoConfigURL')) {
    if ([string]$Current.$name -cne [string]$Before.$name -and [string]$Current.$name -cne [string]$Target.$name) {return $false}
  }
  return $true
}
function Set-BezProxyMode([string]$Mode) {
  $ports=Get-BezProxyPorts -Required
  if (-not (Test-BezProxyReady $ports)) {throw 'Bez owned local proxy is not ready'}
  Initialize-BezProxyCheckpoint
  $before=Get-SystemProxySnapshot
  if ($null -eq $before.Flags) {throw 'Windows native proxy settings are unavailable'}
  $prior=if(Test-Path -LiteralPath $ProxyStatePath){Get-Content -LiteralPath $ProxyStatePath -Raw -Encoding UTF8}else{$null}
  Save-ProxySnapshot
  $snapshot=Get-Content -LiteralPath $ProxyStatePath -Raw -Encoding UTF8 | ConvertFrom-Json
  $target=Get-BezProxyTransitionTarget $before $Mode $ports
  $snapshot|Add-Member -NotePropertyName applied -NotePropertyValue $target -Force
  Write-ProxySnapshot $snapshot
  try {
    Set-BezNativeProxySnapshot $target
    if(-not (Test-SystemProxySnapshot (Get-SystemProxySnapshot) $target)){throw 'Windows did not apply proxy settings'}
  } catch {
    $errorRecord=$_
    $current=Get-SystemProxySnapshot
    if(Test-BezProxyPartialTransition $current $before $target) {
      Set-BezNativeProxySnapshot $before
      if($prior){[IO.File]::WriteAllText($ProxyStatePath,$prior,[Text.UTF8Encoding]::new($false))}
      else{Remove-Item -LiteralPath $ProxyStatePath -Force -ErrorAction SilentlyContinue}
    }
    throw $errorRecord
  }
}
function Enable-BezDirectSystemProxy {Set-BezProxyMode 'direct'}
`;
}
