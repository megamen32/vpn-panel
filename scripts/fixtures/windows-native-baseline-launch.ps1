# The genuine old baseline predates the managed-pipe fix. Start only its
# desktop through disk handles; candidate capture/installer gates stay strict.
function Initialize-BaselineDiskLauncher {
 if('BezBaselineDiskLauncher' -as [type]){return}
 Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
public static class BezBaselineDiskLauncher {
 [StructLayout(LayoutKind.Sequential)] struct SecurityAttributes { public int size;public IntPtr descriptor;[MarshalAs(UnmanagedType.Bool)]public bool inherit; }
 [StructLayout(LayoutKind.Sequential,CharSet=CharSet.Unicode)] struct StartupInfo {
  public int size;public string reserved,desktop,title;public int x,y,width,height,columns,rows,fill,flags;
  public short show,reservedBytes;public IntPtr reservedPointer,stdin,stdout,stderr;
 }
 [StructLayout(LayoutKind.Sequential)] struct StartupInfoEx { public StartupInfo startup;public IntPtr attributes; }
 [StructLayout(LayoutKind.Sequential)] struct ProcessInfo { public IntPtr process,thread;public uint processId,threadId; }
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern IntPtr CreateFileW(string path,uint access,uint share,ref SecurityAttributes security,uint disposition,uint flags,IntPtr template);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool CloseHandle(IntPtr handle);
 [DllImport("kernel32.dll",SetLastError=true)] static extern uint GetFileType(IntPtr handle);
 [DllImport("kernel32.dll")] static extern IntPtr GetStdHandle(int id);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool InitializeProcThreadAttributeList(IntPtr list,int count,uint flags,ref UIntPtr bytes);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool UpdateProcThreadAttribute(IntPtr list,uint flags,UIntPtr attribute,IntPtr value,UIntPtr bytes,IntPtr previous,IntPtr returnedBytes);
 [DllImport("kernel32.dll")] static extern void DeleteProcThreadAttributeList(IntPtr list);
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern bool CreateProcessW(string application,StringBuilder command,IntPtr processSecurity,IntPtr threadSecurity,bool inherit,uint flags,IntPtr environment,string directory,ref StartupInfoEx startup,out ProcessInfo process);
 [DllImport("kernel32.dll",SetLastError=true)] static extern uint WaitForSingleObject(IntPtr handle,uint milliseconds);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool GetExitCodeProcess(IntPtr handle,out uint code);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool TerminateProcess(IntPtr handle,uint code);
 public sealed class Receipt {
  public uint ProcessId,ExitCode,StdoutHandleType,StderrHandleType;
  public bool TimedOut,DirectExitObserved;public long ElapsedMilliseconds;
 }
 static Exception Failure(string operation){return new Win32Exception(Marshal.GetLastWin32Error(),operation);}
 static bool Valid(IntPtr handle){return handle!=IntPtr.Zero && handle!=new IntPtr(-1);}
 static string Quote(string value){
  if(value==null || value.IndexOf('\0')>=0)throw new ArgumentException("Invalid native argument");
  var result=new StringBuilder("\"");int slashes=0;
  foreach(char c in value){
   if(c=='\\'){slashes++;continue;}
   result.Append('\\',c=='"'?slashes*2+1:slashes);slashes=0;result.Append(c);
  }
  return result.Append('\\',slashes*2).Append('"').ToString();
 }
 public static uint[] StandardHandleTypes(){return new uint[]{GetFileType(GetStdHandle(-11)),GetFileType(GetStdHandle(-12))};}
 public static Receipt Run(string executable,string[] arguments,string directory,string stdoutPath,string stderrPath,int timeoutMs){
  if(timeoutMs<1 || timeoutMs>90000 || arguments==null || arguments.Length>16)throw new ArgumentException("Invalid bounded baseline launch");
  var command=new StringBuilder(Quote(executable));foreach(string argument in arguments)command.Append(' ').Append(Quote(argument));
  if(command.Length>=32767)throw new ArgumentException("Native command line is too long");
  var security=new SecurityAttributes{size=Marshal.SizeOf(typeof(SecurityAttributes)),inherit=true};
  IntPtr input=IntPtr.Zero,output=IntPtr.Zero,error=IntPtr.Zero,attributes=IntPtr.Zero,handles=IntPtr.Zero;
  bool attributesReady=false,directExited=false;var process=new ProcessInfo();var clock=Stopwatch.StartNew();
  try{
   input=CreateFileW("NUL",0x80000000,3,ref security,3,0x80,IntPtr.Zero);if(!Valid(input))throw Failure("Open baseline NUL input");
   output=CreateFileW(stdoutPath,0x40000000,3,ref security,1,0x80,IntPtr.Zero);if(!Valid(output))throw Failure("Create baseline stdout file");
   error=CreateFileW(stderrPath,0x40000000,3,ref security,1,0x80,IntPtr.Zero);if(!Valid(error))throw Failure("Create baseline stderr file");
   uint outputType=GetFileType(output),errorType=GetFileType(error);
   if(outputType!=1 || errorType!=1)throw new InvalidOperationException("Baseline output handles must be disk files");
   UIntPtr bytes=UIntPtr.Zero;InitializeProcThreadAttributeList(IntPtr.Zero,1,0,ref bytes);
   if(bytes.ToUInt64()==0 || bytes.ToUInt64()>65536)throw Failure("Size baseline handle attribute list");
   attributes=Marshal.AllocHGlobal(checked((int)bytes.ToUInt64()));
   if(!InitializeProcThreadAttributeList(attributes,1,0,ref bytes))throw Failure("Initialize baseline handle attribute list");
   attributesReady=true;handles=Marshal.AllocHGlobal(IntPtr.Size*3);
   Marshal.WriteIntPtr(handles,0,input);Marshal.WriteIntPtr(handles,IntPtr.Size,output);Marshal.WriteIntPtr(handles,IntPtr.Size*2,error);
   if(!UpdateProcThreadAttribute(attributes,0,new UIntPtr(0x20002),handles,new UIntPtr((uint)(IntPtr.Size*3)),IntPtr.Zero,IntPtr.Zero))throw Failure("Whitelist baseline standard handles");
   var startup=new StartupInfoEx();startup.startup.size=Marshal.SizeOf(typeof(StartupInfoEx));startup.startup.flags=0x100;
   startup.startup.stdin=input;startup.startup.stdout=output;startup.startup.stderr=error;startup.attributes=attributes;
   if(!CreateProcessW(executable,command,IntPtr.Zero,IntPtr.Zero,true,0x08080000,IntPtr.Zero,directory,ref startup,out process))throw Failure("Create baseline launcher");
   CloseHandle(process.thread);process.thread=IntPtr.Zero;
   uint wait=WaitForSingleObject(process.process,(uint)timeoutMs);bool timedOut=wait==0x102;
   if(timedOut){if(!TerminateProcess(process.process,124))throw Failure("Stop timed-out baseline launcher");wait=WaitForSingleObject(process.process,5000);}
   if(wait!=0)throw Failure("Wait for direct baseline launcher");directExited=true;
   uint exit;if(!GetExitCodeProcess(process.process,out exit))throw Failure("Read baseline launcher exit code");
   return new Receipt{ProcessId=process.processId,ExitCode=exit,StdoutHandleType=outputType,StderrHandleType=errorType,TimedOut=timedOut,DirectExitObserved=true,ElapsedMilliseconds=clock.ElapsedMilliseconds};
  }finally{
   if(Valid(process.process) && !directExited){TerminateProcess(process.process,124);WaitForSingleObject(process.process,5000);}
   if(Valid(process.thread))CloseHandle(process.thread);if(Valid(process.process))CloseHandle(process.process);
   if(attributesReady)DeleteProcThreadAttributeList(attributes);if(attributes!=IntPtr.Zero)Marshal.FreeHGlobal(attributes);if(handles!=IntPtr.Zero)Marshal.FreeHGlobal(handles);
   foreach(IntPtr handle in new[]{input,output,error})if(Valid(handle))CloseHandle(handle);
  }
 }
}
'@
}
function Start-OldBaselineDesktop([string]$Executable,[string]$Manifest,[string]$App,[string]$Directory){
 if(-not $IsWindows -or $env:GITHUB_ACTIONS -cne 'true' -or $env:RUNNER_ENVIRONMENT -cne 'github-hosted'){throw 'Old baseline launch requires the disposable native Windows runner'}
 foreach($path in @($Executable,$Manifest,$App,$Directory)){
  $item=Get-Item -LiteralPath $path
  if($item.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Old baseline launch paths must not be reparse points'}
 }
 $executableHash=(Get-FileHash -LiteralPath $Executable -Algorithm SHA256).Hash.ToLowerInvariant()
 $manifestHash=(Get-FileHash -LiteralPath $Manifest -Algorithm SHA256).Hash.ToLowerInvariant()
 $baseline=Get-Content -LiteralPath $Manifest -Raw|ConvertFrom-Json
 Initialize-BaselineDiskLauncher
 $stdout=Join-Path $Directory 'baseline-start.stdout.log';$stderr=Join-Path $Directory 'baseline-start.stderr.log'
 $launch=[BezBaselineDiskLauncher]::Run([IO.Path]::GetFullPath($Executable),[string[]]@('runtime','start'),[IO.Path]::GetFullPath($App),$stdout,$stderr,45000)
 $unchanged=$executableHash -ceq (Get-FileHash -LiteralPath $Executable -Algorithm SHA256).Hash.ToLowerInvariant() -and $manifestHash -ceq (Get-FileHash -LiteralPath $Manifest -Algorithm SHA256).Hash.ToLowerInvariant()
 $receipt=[ordered]@{schema='bez.windows.baseline.launch.v1';sourceCommit=$baseline.sourceCommit;platform=$baseline.platform;launcher=$launch;executableSha256=$executableHash;manifestSha256=$manifestHash;baselineBytesUnchanged=$unchanged;stdout='baseline-start.stdout.log';stderr='baseline-start.stderr.log';arguments=@('runtime','start');fileBacked=true}
 [IO.File]::WriteAllText((Join-Path $Directory 'baseline-start.json'),($receipt|ConvertTo-Json -Depth 6),[Text.UTF8Encoding]::new($false))
 if(-not $unchanged -or $launch.TimedOut -or -not $launch.DirectExitObserved -or $launch.ExitCode -ne 0){throw 'The unchanged old baseline launcher did not complete successfully'}
 return $receipt
}
