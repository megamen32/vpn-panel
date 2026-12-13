param(
 [switch]$DefinitionsOnly,
 [long]$WindowHandle,
 [int]$ExpectedOwner,
 [long]$ExpectedCreation,
 [int]$ExpectedSession,
 [string]$Receipt
)
$ErrorActionPreference='Stop'

# Pure decisions. The UI adapter supplies a bounded snapshot; these functions
# neither read the desktop nor change any setting.
function Get-PrivacyLabel([string]$Name){
 $value=($Name -replace '\s+',' ').Trim()
 $aliases=[ordered]@{
  'Location'='Location';'Find my device'='Find my device'
  'Inking & typing'='Inking & typing';'Improve inking and typing'='Inking & typing'
  'Diagnostic data'='Diagnostic data';'Send optional diagnostic data'='Diagnostic data'
  'Tailored experiences'='Tailored experiences';'Personalized offers'='Tailored experiences'
  'Advertising ID'='Advertising ID'
 }
 foreach($label in $aliases.Keys){
  if($value -ceq $label -or $value.StartsWith($label+': ',[StringComparison]::Ordinal) -or $value.StartsWith($label+', ',[StringComparison]::Ordinal)){
   return $aliases[$label]
  }
 }
 return $null
}
function Get-PrivacyPagePlan($Snapshot){
 if($Snapshot.guardValid -ne $true -or $Snapshot.headingCount -ne 1){throw 'The exact first-logon privacy page is required'}
 if($Snapshot.unsafeCount -ne 0){throw 'Unknown, account, password, restart or security controls are excluded'}
 $options=@($Snapshot.options)
 if($options.Count -lt 1 -or $options.Count -gt 8){throw 'The privacy option count is outside its bound'}
 $seen=@{};$ids=@{}
 foreach($option in $options){
  if($option.label -cnotin @('Location','Find my device','Inking & typing','Diagnostic data','Tailored experiences','Advertising ID')){throw 'Unknown optional privacy control'}
  if($seen.ContainsKey($option.label) -or $ids.ContainsKey($option.id)){throw 'Ambiguous privacy option'}
  $seen[$option.label]=$true;$ids[$option.id]=$true
  if(-not $option.enabled -or $option.state -notin @(0,1)){throw 'Unavailable or indeterminate privacy control'}
 }
 $navigation=@($Snapshot.buttons | Where-Object {$_.name -cin @('Next','Accept')})
 if($navigation.Count -ne 1 -or -not $navigation[0].enabled){throw 'A unique enabled privacy Next or Accept button is required'}
 foreach($button in @($Snapshot.buttons)){
  if($button.name -cnotin @('Next','Accept','Learn more')){throw 'Unknown privacy action'}
 }
 [pscustomobject]@{
  pageKey=((@($options.label | Sort-Object -CaseSensitive) -join '|')+'::'+$navigation[0].name)
  turnOff=@($options | Where-Object {$_.state -eq 1} | ForEach-Object {$_.id})
  navigationId=$navigation[0].id
  navigation=$navigation[0].name
 }
}
if($DefinitionsOnly){return}

if($env:OS -cne 'Windows_NT' -or $env:GITHUB_ACTIONS -cne 'true' -or $env:RUNNER_ENVIRONMENT -cne 'github-hosted' -or $env:GITHUB_REPOSITORY -cne 'megamen32/vpn-panel'){
 throw 'This worker is restricted to the disposable public GitHub-hosted runner'
}
if($WindowHandle -le 0 -or $ExpectedOwner -le 0 -or $ExpectedCreation -le 0 -or $ExpectedSession -le 0){throw 'Exact observed window identity is required'}
if([IO.Path]::GetFullPath($Receipt) -cne (Join-Path $env:RUNNER_TEMP 'bez-shell-privacy-ab\privacy-uia.json')){throw 'Only the owned A/B receipt path is allowed'}
if(Test-Path -LiteralPath $Receipt){throw 'Preserve the existing UIA receipt'}

Add-Type -AssemblyName UIAutomationClient,UIAutomationTypes,WindowsBase
Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
public static class BezPrivacyWindow {
 [StructLayout(LayoutKind.Sequential)] struct Time {public uint low,high;}
 [StructLayout(LayoutKind.Sequential)] struct Rect {public int left,top,right,bottom;}
 [DllImport("kernel32.dll")] static extern uint GetCurrentProcessId();
 [DllImport("kernel32.dll")] static extern uint GetCurrentThreadId();
 [DllImport("kernel32.dll")] static extern bool ProcessIdToSessionId(uint p,out uint s);
 [DllImport("kernel32.dll")] static extern IntPtr OpenProcess(uint a,bool i,uint p);
 [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
 [DllImport("kernel32.dll")] static extern bool IsWow64Process2(IntPtr h,out ushort p,out ushort n);
 [DllImport("kernel32.dll")] static extern bool GetProcessTimes(IntPtr p,out Time c,out Time e,out Time k,out Time u);
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode)] static extern bool QueryFullProcessImageNameW(IntPtr p,uint f,StringBuilder b,ref uint n);
 [DllImport("user32.dll")] static extern IntPtr GetProcessWindowStation();
 [DllImport("user32.dll")] static extern IntPtr GetThreadDesktop(uint t);
 [DllImport("user32.dll")] static extern IntPtr OpenInputDesktop(uint f,bool i,uint a);
 [DllImport("user32.dll")] static extern bool CloseDesktop(IntPtr d);
 [DllImport("user32.dll",CharSet=CharSet.Unicode)] static extern bool GetUserObjectInformationW(IntPtr h,int i,StringBuilder b,int n,out int r);
 [DllImport("user32.dll")] static extern IntPtr GetForegroundWindow();
 [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr h,out uint p);
 [DllImport("user32.dll",CharSet=CharSet.Unicode)] static extern int GetClassNameW(IntPtr h,StringBuilder b,int n);
 [DllImport("user32.dll")] static extern bool IsWindow(IntPtr h);
 [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr h);
 [DllImport("user32.dll")] static extern bool GetWindowRect(IntPtr h,out Rect r);
 [DllImport("user32.dll")] static extern int GetSystemMetrics(int i);
 static string Name(IntPtr h){var b=new StringBuilder(128);int n;return GetUserObjectInformationW(h,2,b,256,out n)?b.ToString():"unavailable";}
 static void Desktop(){
  if(Name(GetProcessWindowStation())!="WinSta0" || Name(GetThreadDesktop(GetCurrentThreadId()))!="Default")throw new InvalidOperationException("ordinary interactive desktop required");
  var d=OpenInputDesktop(0,false,1);if(d==IntPtr.Zero)throw new InvalidOperationException("input desktop unavailable");
  try{if(Name(d)!="Default")throw new InvalidOperationException("secure or logon desktop excluded");}finally{CloseDesktop(d);}
 }
 public static void Check(long window,int owner,long created,int session){
  Desktop();var w=new IntPtr(window);uint pid,currentSession,ownerSession;
  if(!IsWindow(w) || !IsWindowVisible(w) || GetForegroundWindow()!=w)throw new InvalidOperationException("observed privacy window lost foreground ownership");
  GetWindowThreadProcessId(w,out pid);
  if(pid!=(uint)owner || !ProcessIdToSessionId(pid,out ownerSession) || !ProcessIdToSessionId(GetCurrentProcessId(),out currentSession) || ownerSession!=session || currentSession!=session)throw new InvalidOperationException("privacy session or process changed");
  var cls=new StringBuilder(128);GetClassNameW(w,cls,cls.Capacity);Rect r;
  if(cls.ToString()!="Windows.UI.Core.CoreWindow" || !GetWindowRect(w,out r) || r.left!=0 || r.top!=0 || r.right!=GetSystemMetrics(0) || r.bottom!=GetSystemMetrics(1))throw new InvalidOperationException("exact full-screen privacy class required");
  var p=OpenProcess(0x1000,false,pid);if(p==IntPtr.Zero)throw new InvalidOperationException("privacy owner unavailable");
  try{
   Time c,e,k,u;ushort pm,nm;var path=new StringBuilder(32768);uint size=(uint)path.Capacity;
   if(!GetProcessTimes(p,out c,out e,out k,out u) || (long)(((ulong)c.high<<32)|c.low)!=created)throw new InvalidOperationException("privacy owner creation identity changed");
   if(!IsWow64Process2(p,out pm,out nm) || pm!=0 || nm!=0xaa64)throw new InvalidOperationException("native ARM64 privacy owner required");
   if(!QueryFullProcessImageNameW(p,0,path,ref size) || !String.Equals(path.ToString(),Path.Combine(Environment.GetEnvironmentVariable("SystemRoot"),"System32","WWAHost.exe"),StringComparison.OrdinalIgnoreCase))throw new InvalidOperationException("exact Windows privacy host required");
  }finally{CloseHandle(p);}
 }
 public static bool Closed(long window,int owner){
  Desktop();var w=new IntPtr(window);if(!IsWindow(w))return true;
  uint pid;GetWindowThreadProcessId(w,out pid);if(pid!=(uint)owner)throw new InvalidOperationException("privacy window identity recycled");
  return !IsWindowVisible(w);
 }
}
'@

$report=[ordered]@{schema='bez.windows.privacy.uia.v1';actionHead=$env:GITHUB_SHA;runId=$env:GITHUB_RUN_ID;releaseAcceptance=$false;state='observing';windowHandle=$WindowHandle;ownerId=$ExpectedOwner;ownerCreation=$ExpectedCreation;sessionId=$ExpectedSession;snapshots=@();actions=@();error=$null}
$clock=[Diagnostics.Stopwatch]::StartNew()
function Save-PrivacyReceipt {
 $bytes=[Text.UTF8Encoding]::new($false).GetBytes(($report|ConvertTo-Json -Depth 12))
 if($bytes.Length -gt 262144){throw 'UIA metadata exceeded its fixed bound'}
 $temp=$Receipt+'.tmp';$stream=[IO.File]::Open($temp,[IO.FileMode]::Create,[IO.FileAccess]::Write,[IO.FileShare]::None)
 try{$stream.Write($bytes,0,$bytes.Length);$stream.Flush($true)}finally{$stream.Dispose()}
 if(Test-Path -LiteralPath $Receipt){[IO.File]::Replace($temp,$Receipt,$null)}else{[IO.File]::Move($temp,$Receipt)}
}
function Assert-PrivacyWindow {
 if($clock.Elapsed.TotalSeconds -gt 60){throw 'Privacy readiness exceeded its bounded elapsed time'}
 [BezPrivacyWindow]::Check($WindowHandle,$ExpectedOwner,$ExpectedCreation,$ExpectedSession)
}
function Get-PublicName([string]$Name){
 $value=($Name -replace '\s+',' ').Trim()
 if($value -cin @('Choose privacy settings for your device','Next','Accept','Learn more','Yes','No','Required only','Optional')){return $value}
 $label=Get-PrivacyLabel $value
 if($null -ne $label){return $label}
 return '[other public page text]'
}
function Read-PrivacySnapshot {
 Assert-PrivacyWindow
 $root=[Windows.Automation.AutomationElement]::FromHandle([IntPtr]$WindowHandle)
 if($root.Current.ProcessId -ne $ExpectedOwner){throw 'UIA owner disagrees with the observed window'}
 $walker=[Windows.Automation.TreeWalker]::ControlViewWalker
 $queue=[Collections.Generic.Queue[object]]::new();$queue.Enqueue(@{element=$root;parent=-1;depth=0})
 $nodes=[Collections.Generic.List[object]]::new();$elements=@{};$raw=@{}
 while($queue.Count -gt 0){
  if($nodes.Count -ge 128){throw 'Privacy UIA tree exceeded its fixed bound'}
  $item=$queue.Dequeue();$element=$item.element;$c=$element.Current
  if($item.depth -gt 12){throw 'Privacy UIA depth exceeded its fixed bound'}
  $id=(@($element.GetRuntimeId()) -join '.');if($id.Length -gt 128 -or $elements.ContainsKey($id)){throw 'Ambiguous UIA identity'}
  $name=($c.Name -replace '\s+',' ').Trim();$rect=$c.BoundingRectangle
  $visible=(-not $c.IsOffscreen -and $rect.Width -gt 0 -and $rect.Height -gt 0)
  [object]$toggle=$null;[object]$invoke=$null
  $hasToggle=$element.TryGetCurrentPattern([Windows.Automation.TogglePattern]::Pattern,[ref]$toggle)
  $hasInvoke=$element.TryGetCurrentPattern([Windows.Automation.InvokePattern]::Pattern,[ref]$invoke)
  $state=$null;if($hasToggle){$state=[int]$toggle.Current.ToggleState}
  $index=$nodes.Count;$automationId=$c.AutomationId
  if($automationId -cnotmatch '^[A-Za-z0-9._:-]{0,96}$'){$automationId='[redacted]'}
  $nodes.Add([pscustomobject]@{index=$index;parent=$item.parent;depth=$item.depth;id=$id;automationId=$automationId;name=(Get-PublicName $name);controlType=$c.ControlType.Id;visible=$visible;enabled=$c.IsEnabled;password=$c.IsPassword;hasToggle=$hasToggle;hasInvoke=$hasInvoke;state=$state;label=(Get-PrivacyLabel $name)})
  $elements[$id]=@{element=$element;toggle=$toggle;invoke=$invoke};$raw[$id]=$name
  $child=$walker.GetFirstChild($element);$siblings=0
  while($null -ne $child){
   if(++$siblings -gt 128 -or ($queue.Count+$nodes.Count) -ge 128){throw 'Privacy UIA child count exceeded its fixed bound'}
   $queue.Enqueue(@{element=$child;parent=$index;depth=($item.depth+1)});$child=$walker.GetNextSibling($child)
  }
 }
 # An unnamed Yes/No switch must have exactly one recognized option label in
 # its nearest parent group. No positional or coordinate-based association.
 foreach($node in $nodes){
  if($node.visible -and $node.hasToggle -and $null -eq $node.label -and $raw[$node.id] -cin @('Yes','No','Required only','Optional')){
   $parent=$node.parent
   if($parent -ge 0){
    $labels=@($nodes | Where-Object {$_.parent -eq $parent -and $null -ne $_.label} | ForEach-Object {$_.label} | Select-Object -Unique)
    if($labels.Count -eq 1){$node.label=$labels[0]}
   }
  }
 }
 $unsafe=0;$options=@();$buttons=@();$heading=0
 foreach($node in $nodes){
  if(-not $node.visible){continue}
  $name=$raw[$node.id]
  if($name -ceq 'Choose privacy settings for your device'){$heading++}
  if($node.password -or $node.controlType -in @(50003,50004,50013) -or $name -match '^(Sign in|Sign-in|Add an account|Create an account|Microsoft account|Enter.*password|Password|Restart|Windows Security|User Account Control)(\b|$)'){$unsafe++}
  if($node.hasToggle){$options+=@{id=$node.id;label=$node.label;state=$node.state;enabled=$node.enabled}}
  elseif($node.hasInvoke){$buttons+=@{id=$node.id;name=$name;enabled=$node.enabled}}
 }
 Assert-PrivacyWindow
 [pscustomobject]@{guardValid=$true;headingCount=$heading;unsafeCount=$unsafe;options=$options;buttons=$buttons;nodes=$nodes.ToArray();elements=$elements}
}
function Record-PrivacySnapshot($Snapshot,[string]$Phase){
 if($report.snapshots.Count -ge 10){throw 'Privacy snapshot count exceeded its fixed bound'}
 $report.snapshots+=@{phase=$Phase;headingCount=$Snapshot.headingCount;unsafeCount=$Snapshot.unsafeCount;nodes=$Snapshot.nodes}
 Save-PrivacyReceipt
}

Save-PrivacyReceipt
try{
 $previousPage=$null;$toggleCount=0;$accepted=$false
 for($page=0;$page -lt 4;$page++){
  $snapshot=Read-PrivacySnapshot;Record-PrivacySnapshot $snapshot ('page-'+$page+'-before')
  $plan=Get-PrivacyPagePlan $snapshot
  if($null -ne $previousPage -and $plan.pageKey -ceq $previousPage){throw 'Privacy Next did not advance to a new page'}
  foreach($id in $plan.turnOff){
   if(++$toggleCount -gt 16){throw 'Privacy toggle count exceeded its fixed bound'}
   Assert-PrivacyWindow
   $target=$snapshot.elements[$id];$state=[int]$target.toggle.Current.ToggleState
   if($state -ne 1){throw 'Privacy control changed before its explicit Off action'}
   $label=(@($snapshot.options | Where-Object {$_.id -ceq $id}))[0].label
   $action=[ordered]@{kind='optional-off';page=$page;id=$id;label=$label;before=$state;status='intent'}
   $report.actions+=@($action);Save-PrivacyReceipt
   $target.toggle.Toggle()
   if([int]$target.toggle.Current.ToggleState -ne 0){throw 'Privacy option did not become Off'}
   $action.status='confirmed';$action['after']=0;Save-PrivacyReceipt
  }
  $ready=Read-PrivacySnapshot;Record-PrivacySnapshot $ready ('page-'+$page+'-off')
  $next=Get-PrivacyPagePlan $ready
  if($next.pageKey -cne $plan.pageKey -or $next.turnOff.Count -ne 0){throw 'Privacy page or optional settings changed before navigation'}
  Assert-PrivacyWindow
  $action=[ordered]@{kind='privacy-navigation';page=$page;id=$next.navigationId;name=$next.navigation;status='intent'}
  $report.actions+=@($action);Save-PrivacyReceipt
  $ready.elements[$next.navigationId].invoke.Invoke()
  $action.status='invoked';Save-PrivacyReceipt
  if($next.navigation -ceq 'Accept'){$accepted=$true;break}
  $previousPage=$next.pageKey
  $advanced=$false
  for($retry=0;$retry -lt 20;$retry++){
   Start-Sleep -Milliseconds 150
   $check=Read-PrivacySnapshot;$checkPlan=Get-PrivacyPagePlan $check
   if($checkPlan.pageKey -cne $previousPage){$advanced=$true;break}
  }
  if(-not $advanced){throw 'Privacy Next did not change the recognized page within its bound'}
 }
 if(-not $accepted){throw 'Privacy flow exceeded its page bound without Accept'}
 $closed=$false
 for($retry=0;$retry -lt 30;$retry++){
  if([BezPrivacyWindow]::Closed($WindowHandle,$ExpectedOwner)){$closed=$true;break}
  Start-Sleep -Milliseconds 150
  if($clock.Elapsed.TotalSeconds -gt 60){throw 'Privacy readiness exceeded its bounded elapsed time'}
 }
 if(-not $closed){throw 'Privacy window did not close after Accept'}
 $report.state='completed';Save-PrivacyReceipt
}catch{
 $reason=$_.Exception.Message;if($reason.Length -gt 300){$reason=$reason.Substring(0,300)}
 $report.state='aborted';$report.error=@{type=$_.Exception.GetType().FullName;hresult=$_.Exception.HResult;reason=$reason}
 Save-PrivacyReceipt
 throw 'Privacy readiness aborted; its bounded UIA evidence is preserved'
}
