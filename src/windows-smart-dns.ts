import { createHash } from "node:crypto";
import { bezSmartDnsCompilerPython, bezSmartDnsCorePython } from "./bez-smart-dns-core.js";

// Vendor versions and archive hashes are fixed at build time; never trust a downloaded checksum.
export const WINDOWS_SMART_DNS_RUNTIME = {
  singBoxVersion: "1.13.14",
  pythonVersion: "3.14.10",
  amd64: {
    singBox: {url:"https://github.com/SagerNet/sing-box/releases/download/v1.13.14/sing-box-1.13.14-windows-amd64.zip",sha256:"f580782c6dd10f7691c66cea1d7c421813c5fbf7e305d1ee7ce0c3a40d196341"},
    python: {url:"https://www.python.org/ftp/python/3.14.10/python-3.14.10-embed-amd64.zip",sha256:"90905e64a840557d8c1bc4f5b74db3d7ee85e3ffb217611cac1c7813acea4159"},
  },
  arm64: {
    singBox: {url:"https://github.com/SagerNet/sing-box/releases/download/v1.13.14/sing-box-1.13.14-windows-arm64.zip",sha256:"b22b597063ccb0e2e4fff53f677fe896e882ec5560d74d8db4fca5a0fed0a7b6"},
    python: {url:"https://www.python.org/ftp/python/3.14.10/python-3.14.10-embed-arm64.zip",sha256:"bbe116bb1248820359cbf25127ac5c7794ea161869d83686cfbc9a45203ff836"},
  },
} as const;

export const windowsSmartDnsFileSecurityPowerShell = String.raw`
function New-BezDnsAcl([bool]$Directory) {
  $acl=if($Directory){New-Object Security.AccessControl.DirectorySecurity}else{New-Object Security.AccessControl.FileSecurity}
  $acl.SetAccessRuleProtection($true,$false)
  $acl.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
  $inherit=if($Directory){[Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit'}else{[Security.AccessControl.InheritanceFlags]::None}
  foreach($sid in @('S-1-5-18','S-1-5-32-544')) {
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new($sid),'FullControl',$inherit,'None','Allow'))
  }
  $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new('S-1-5-32-545'),'ReadAndExecute',$inherit,'None','Allow'))
  return $acl
}
function Assert-BezDnsProtectedPath([string]$Path) {
  $item=Get-Item -LiteralPath $Path -Force -ErrorAction Stop
  if($item.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Smart DNS protected path must not be a link'}
  $acl=Get-Acl -LiteralPath $Path -ErrorAction Stop
  $owner=$acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
  if($owner -notin @('S-1-5-18','S-1-5-32-544')){throw 'Smart DNS protected path has an untrusted owner'}
  $write=[Security.AccessControl.FileSystemRights]'Write,Delete,DeleteSubdirectoriesAndFiles,ChangePermissions,TakeOwnership'
  foreach($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
    if($rule.AccessControlType -eq 'Allow' -and ($rule.FileSystemRights -band $write) -ne 0 -and $rule.IdentityReference.Value -notin @('S-1-5-18','S-1-5-32-544')){
      throw 'Smart DNS protected path is writable by another principal'
    }
  }
}
function New-BezDnsProtectedDirectory([string]$Path) {
  if(Test-Path -LiteralPath $Path){Assert-BezDnsProtectedPath $Path;return}
  $null=[IO.Directory]::CreateDirectory($Path,(New-BezDnsAcl $true))
}
function New-BezDnsProtectedFile([string]$Path,[byte[]]$Bytes) {
  # .NET Framework creates the owner/DACL atomically, before a user can open the file.
  $stream=[IO.FileStream]::new($Path,[IO.FileMode]::CreateNew,[Security.AccessControl.FileSystemRights]::Write,[IO.FileShare]::None,65536,[IO.FileOptions]::WriteThrough,(New-BezDnsAcl $false))
  try {if($Bytes.Length){$stream.Write($Bytes,0,$Bytes.Length)};$stream.Flush($true)}finally{$stream.Dispose()}
}
function Expand-BezDnsProtectedArchive([string]$Archive,[string]$Destination) {
  Add-Type -AssemblyName System.IO.Compression
  New-BezDnsProtectedDirectory $Destination
  $base=[IO.Path]::GetFullPath($Destination)+[IO.Path]::DirectorySeparatorChar
  $source=[IO.File]::Open($Archive,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
  $zip=$null
  try {
    $zip=[IO.Compression.ZipArchive]::new($source,[IO.Compression.ZipArchiveMode]::Read,$false)
    foreach($entry in $zip.Entries) {
      $relative=$entry.FullName.Replace('/',[IO.Path]::DirectorySeparatorChar)
      $target=[IO.Path]::GetFullPath((Join-Path $Destination $relative))
      if(-not $target.StartsWith($base,[StringComparison]::OrdinalIgnoreCase)){throw 'Unsafe Smart DNS archive path'}
      $directory=if($entry.FullName.EndsWith('/')){$target}else{Split-Path $target}
      $parts=$directory.Substring($Destination.Length).TrimStart([IO.Path]::DirectorySeparatorChar).Split([IO.Path]::DirectorySeparatorChar)
      $current=$Destination
      foreach($part in $parts){if($part){$current=Join-Path $current $part;New-BezDnsProtectedDirectory $current}}
      if($entry.FullName.EndsWith('/')){continue}
      if($entry.Length -gt 268435456){throw 'Smart DNS archive entry is too large'}
      $inputStream=$entry.Open()
      $output=[IO.FileStream]::new($target,[IO.FileMode]::CreateNew,[Security.AccessControl.FileSystemRights]::Write,[IO.FileShare]::None,65536,[IO.FileOptions]::WriteThrough,(New-BezDnsAcl $false))
      try {$inputStream.CopyTo($output);$output.Flush($true)}finally{$inputStream.Dispose();$output.Dispose()}
    }
  } finally {if($zip){$zip.Dispose()};$source.Dispose()}
}
`;

export const windowsSmartDnsWorkerPowerShell = String.raw`param([switch]$Recover)
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
$Runtime=$PSScriptRoot
$Root=Split-Path (Split-Path $Runtime)
# The fixed SYSTEM task must not load a user's PowerShell modules or executables.
$systemDirectory=[Environment]::GetFolderPath([Environment+SpecialFolder]::System)
$env:PSModulePath=Join-Path $systemDirectory 'WindowsPowerShell\v1.0\Modules'
$env:PATH=$systemDirectory+';'+(Split-Path $systemDirectory)
$script:BezDnsWorkerFailed=$false
$OwnerPath=Join-Path $Root 'owner.json'
$JournalPath=Join-Path $Root 'dns-journal.json'
$StatusPath=Join-Path $Root 'status.json'
$Config=Join-Path $Root 'sing-box.json'
$SingBox=Join-Path $Runtime 'bin\sing-box.exe'
$Python=Join-Path $Runtime 'python\python.exe'

${windowsSmartDnsFileSecurityPowerShell}
function Write-BezDnsJson([string]$Path,$Value) {
  $next=$Path+'.'+[Guid]::NewGuid().ToString('N')+'.tmp'
  try {
    $bytes=[Text.UTF8Encoding]::new($false).GetBytes(($Value|ConvertTo-Json -Depth 100 -Compress))
    New-BezDnsProtectedFile $next $bytes
    if (Test-Path -LiteralPath $Path) { [IO.File]::Replace($next,$Path,[NullString]::Value) } else { [IO.File]::Move($next,$Path) }
  } finally { if (Test-Path -LiteralPath $next) { Remove-Item -LiteralPath $next -Force } }
}
function Read-BezDnsJson([string]$Path,[int]$Limit=4194304) {
  $file=Get-Item -LiteralPath $Path -ErrorAction Stop
  if (($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $file.Length -gt $Limit) { throw 'Invalid Smart DNS file' }
  return Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json
}
function Get-BezDnsAdapter([string]$Guid) {
  return @(Get-NetAdapter -IncludeHidden -ErrorAction Stop | Where-Object { [string]$_.InterfaceGuid -eq $Guid }) | Select-Object -First 1
}
function Get-BezDnsFamilies($Adapter) {
  $result=@()
  foreach ($family in @('IPv4','IPv6')) {
    $dns=Get-DnsClientServerAddress -InterfaceIndex $Adapter.InterfaceIndex -AddressFamily $family -ErrorAction Stop
    if (-not $dns) { continue }
    $service=if ($family -eq 'IPv4') {'Tcpip'} else {'Tcpip6'}
    $key='HKLM:\SYSTEM\CurrentControlSet\Services\'+$service+'\Parameters\Interfaces\'+([Guid]$Adapter.InterfaceGuid).ToString('B')
    $settings=Get-ItemProperty -LiteralPath $key -ErrorAction Stop
    $static=@(([string]$settings.NameServer -split '[,\s]+') | Where-Object { $_ })
    $result+= [pscustomobject]@{
      guid=[string]$Adapter.InterfaceGuid;family=$family;automatic=($static.Count -eq 0)
      servers=@($dns.ServerAddresses);static=@($static)
    }
  }
  return $result
}
function Get-BezDnsCurrent($Entry) {
  $adapter=Get-BezDnsAdapter ([string]$Entry.guid)
  if (-not $adapter) { return $null }
  return Get-DnsClientServerAddress -InterfaceIndex $adapter.InterfaceIndex -AddressFamily $Entry.family -ErrorAction Stop
}
function Test-BezDnsEqual($Left,$Right) {
  return ([string]::Join('|',@($Left)) -ceq [string]::Join('|',@($Right)))
}
function Get-BezDnsTarget([string]$Family) {
  if ($Family -eq 'IPv4') { return @('127.0.0.1') }
  if ($Family -eq 'IPv6') { return @('::1') }
  throw 'Unsupported DNS address family'
}
function Get-BezDnsCandidates {
  # Physical adapters only: never rewrite another VPN, Hyper-V, WSL or loopback adapter.
  return @(Get-NetAdapter -Physical -ErrorAction Stop | Where-Object { $_.Status -eq 'Up' } | Where-Object {
    $index=$_.InterfaceIndex
    @(Get-NetRoute -InterfaceIndex $index -ErrorAction SilentlyContinue | Where-Object {
      $_.DestinationPrefix -in @('0.0.0.0/0','::/0') -and $_.NextHop -notin @('0.0.0.0','::')
    }).Count -gt 0
  })
}
function Restore-BezDnsJournal($Journal) {
  $pending=@();$conflicts=@();$failed=0
  foreach ($entry in @($Journal.entries)) {
    try {
      $current=Get-BezDnsCurrent $entry
      if (-not $current) { $pending+=$entry; continue }
      $currentSettings=@(Get-BezDnsFamilies (Get-BezDnsAdapter $entry.guid) | Where-Object {$_.family -eq $entry.family})[0]
      # A later owner, including a user switching back to DHCP, wins.
      if ($currentSettings.automatic -or -not (Test-BezDnsEqual $current.ServerAddresses $entry.applied)) {
        $conflicts+=@{guid=$entry.guid;family=$entry.family};continue
      }
      if ($entry.before.automatic) { Set-DnsClientServerAddress -InputObject $current -ResetServerAddresses -ErrorAction Stop }
      else { Set-DnsClientServerAddress -InputObject $current -ServerAddresses @($entry.before.static) -ErrorAction Stop }
      $after=@(Get-BezDnsFamilies (Get-BezDnsAdapter $entry.guid) | Where-Object {$_.family -eq $entry.family})[0]
      if ($entry.before.automatic) { if(-not $after.automatic){throw 'DHCP DNS restoration did not apply'} }
      elseif ($after.automatic -or -not (Test-BezDnsEqual $after.servers $entry.before.static)) {throw 'Static DNS restoration did not apply'}
    } catch { $pending+=$entry;$failed++ }
  }
  $Journal.entries=@($pending)
  Write-BezDnsJson $JournalPath $Journal
  try { Clear-DnsClientCache -ErrorAction Stop } catch {}
  return @{pending=$pending.Count;failed=$failed;conflicts=@($conflicts)}
}
function Add-BezDnsAdapters($Journal) {
  foreach ($adapter in @(Get-BezDnsCandidates)) {
    foreach ($before in @(Get-BezDnsFamilies $adapter)) {
      if (@($Journal.entries | Where-Object {$_.guid -eq $before.guid -and $_.family -eq $before.family}).Count) { continue }
      $entry=[pscustomobject]@{guid=$before.guid;family=$before.family;before=$before;applied=@(Get-BezDnsTarget $before.family)}
      $Journal.entries=@($Journal.entries)+@($entry)
      # Persist intent before each mutation so an interrupted setter remains recoverable.
      Write-BezDnsJson $JournalPath $Journal
      $current=Get-BezDnsCurrent $entry
      if (-not $current) { throw 'Network adapter disappeared' }
      Set-DnsClientServerAddress -InputObject $current -ServerAddresses $entry.applied -ErrorAction Stop
      $readback=Get-BezDnsCurrent $entry
      if (-not (Test-BezDnsEqual $readback.ServerAddresses $entry.applied)) { throw 'DNS settings were not applied' }
    }
  }
}
function Assert-BezDnsOwned($Journal) {
  foreach ($entry in @($Journal.entries)) {
    $current=Get-BezDnsCurrent $entry
    if (-not $current) { continue }
    $adapter=Get-BezDnsAdapter $entry.guid
    if ($adapter.Status -ne 'Up') { continue }
    if (-not (Test-BezDnsEqual $current.ServerAddresses $entry.applied)) { throw 'DNS ownership changed' }
  }
}
function Invoke-BezDnsPython([string]$Script,[string[]]$Arguments,[string]$InputText) {
  $start=New-Object Diagnostics.ProcessStartInfo
  $start.FileName=$Python;$start.UseShellExecute=$false;$start.CreateNoWindow=$true
  $start.RedirectStandardInput=$true;$start.RedirectStandardOutput=$true;$start.RedirectStandardError=$true
  $start.StandardOutputEncoding=[Text.Encoding]::UTF8;$start.StandardErrorEncoding=[Text.Encoding]::UTF8
  $all=@('-I',$Script)+$Arguments
  $start.Arguments=(@($all|ForEach-Object {
    if ($_ -match '[\x00-\x1f"]' -or $_.EndsWith('\')) { throw 'Invalid compiler argument' }
    '"'+$_+'"'
  }) -join ' ')
  $p=[Diagnostics.Process]::Start($start)
  try {
    $out=$p.StandardOutput.ReadToEndAsync();$err=$p.StandardError.ReadToEndAsync()
    $p.StandardInput.Write($InputText);$p.StandardInput.Close()
    if (-not $p.WaitForExit(15000)) { try {$p.Kill()} catch {};throw 'Smart DNS compiler timed out' }
    if (-not $out.Wait(1000) -or -not $err.Wait(1000) -or $p.ExitCode -ne 0) { throw 'Smart DNS policy is invalid' }
    return $out.Result
  } finally { $p.Dispose() }
}
function Test-BezDnsLocal($Process) {
  if ($Process.HasExited) { return $false }
  try {
    $udp=@(Get-NetUDPEndpoint -LocalPort 53 -ErrorAction Stop)
    $tcp=@(Get-NetTCPConnection -State Listen -LocalPort 53 -ErrorAction Stop)
    foreach($address in @('127.0.0.1','::1')) {
      if(@($udp|Where-Object {$_.LocalAddress -eq $address -and $_.OwningProcess -eq $Process.Id}).Count -ne 1 -or
         @($tcp|Where-Object {$_.LocalAddress -eq $address -and $_.OwningProcess -eq $Process.Id}).Count -ne 1){return $false}
    }
  } catch {return $false}
  foreach ($server in @('127.0.0.1','::1')) {
    try {
      $answer=@(Resolve-DnsName -Name 'bez-smart-dns.invalid' -Type A -Server $server -DnsOnly -NoHostsFile -QuickTimeout -ErrorAction Stop)
      if (@($answer | Where-Object { $_.IPAddress -eq '127.0.0.1' }).Count -eq 0) { return $false }
    } catch { return $false }
  }
  return $true
}
function Test-BezDnsUpstream([int]$Port,[string]$AppPath,[string]$ExpectedSid) {
  try {
    $listeners=@(Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction Stop | Where-Object {$_.LocalAddress -eq '127.0.0.1'})
    if ($listeners.Count -ne 1) { return $false }
    $process=Get-CimInstance Win32_Process -Filter ('ProcessId='+[int]$listeners[0].OwningProcess) -ErrorAction Stop
    $owner=Invoke-CimMethod -InputObject $process -MethodName GetOwnerSid -ErrorAction Stop
    if($owner.ReturnValue -ne 0 -or $owner.Sid -cne $ExpectedSid){return $false}
    $expected=Join-Path $AppPath 'bin\xray.exe'
    if (-not [string]::Equals([string]$process.ExecutablePath,$expected,[StringComparison]::OrdinalIgnoreCase)) { return $false }
    return ([string]$process.CommandLine).IndexOf((Join-Path $AppPath 'config.json'),[StringComparison]::OrdinalIgnoreCase) -ge 0
  } catch { return $false }
}
function Get-BezDnsPublicHealth {
  $responses=@()
  foreach ($probe in @(@{url='https://www.google.com/generate_204';expected=204},@{url='https://chatgpt.com/robots.txt';expected=200})) {
    $status=0
    try {
      # Empty proxy forces the normal Windows resolver and IP route.
      $request=[Net.HttpWebRequest]::Create($probe.url)
      $request.Proxy=$null;$request.Timeout=8000;$request.ReadWriteTimeout=8000;$request.AllowAutoRedirect=$false
      $response=$request.GetResponse()
      try {$status=[int]$response.StatusCode} finally {$response.Close()}
    } catch { if ($_.Exception.Response) {$status=[int]$_.Exception.Response.StatusCode;$_.Exception.Response.Close()} }
    $responses+=@{url=$probe.url;httpCode=$status;expected=($status -eq $probe.expected)}
  }
  return @{ok=(@($responses|Where-Object {-not $_.expected}).Count -eq 0);probes=@($responses)}
}
function Stop-BezDnsProcess($Process) {
  if ($Process -and -not $Process.HasExited) {
    try { $Process.Kill();$null=$Process.WaitForExit(5000) } catch {}
  }
}
function Complete-BezDnsShutdown($Journal,$Process) {
  $restored=Restore-BezDnsJournal $Journal
  # A transient setter error must not strand owned loopback DNS without its resolver.
  # Keep the receipt and process alive for the fixed recovery task to retry.
  if (-not $restored.failed) {
    Stop-BezDnsProcess $Process
    if ($Process) {Remove-Item -LiteralPath (Join-Path $Root 'process.json') -Force -ErrorAction SilentlyContinue}
  }
  return $restored
}
function Stop-BezDnsOrphan {
  $path=Join-Path $Root 'process.json'
  if (-not (Test-Path -LiteralPath $path)) {return}
  $record=Read-BezDnsJson $path 16384
  $process=Get-Process -Id ([int]$record.pid) -ErrorAction SilentlyContinue
  if ($process) {
    $cim=Get-CimInstance Win32_Process -Filter ('ProcessId='+[int]$record.pid) -ErrorAction Stop
    if ($process.StartTime.ToUniversalTime().ToString('o') -cne [string]$record.startedAt -or
        -not [String]::Equals($process.Path,[string]$record.executable,[StringComparison]::OrdinalIgnoreCase) -or
        ([string]$record.executable).IndexOf($Root+'\releases\',[StringComparison]::OrdinalIgnoreCase) -ne 0 -or
        ([string]$cim.CommandLine).IndexOf($Config,[StringComparison]::OrdinalIgnoreCase) -lt 0) {Remove-Item -LiteralPath $path -Force;return}
    Stop-BezDnsProcess $process
  }
  Remove-Item -LiteralPath $path -Force
}
function Invoke-BezDnsActivation($Journal,$Request,$Process) {
  try {
    if (-not (Test-BezDnsLocal $Process)) { throw 'Local DNS listener failed' }
    if (@(Get-BezDnsCandidates).Count -eq 0) { throw 'No active physical network adapter' }
    Add-BezDnsAdapters $Journal
    Assert-BezDnsOwned $Journal
    if (-not (Test-BezDnsLocal $Process)) { throw 'Local DNS listener failed after applying DNS' }
    $effective=@(Resolve-DnsName -Name 'bez-smart-dns.invalid' -Type A -DnsOnly -NoHostsFile -QuickTimeout -ErrorAction Stop)
    if(@($effective|Where-Object {$_.IPAddress -eq '127.0.0.1'}).Count -eq 0){throw 'Windows is not using the local DNS resolver'}
  } catch {
    $restore=Restore-BezDnsJournal $Journal
    if ($restore.failed) { throw 'Smart DNS failed; DNS restoration is pending' }
    throw
  }
}
function Assert-BezDnsRequest($Request) {
  if(-not $Request -or $Request.schema -cne 'bez.smartdns.request.v1' -or $Request.enabled -isnot [bool] -or [string]$Request.id -cnotmatch '^[0-9a-f]{32}$'){throw 'Invalid Smart DNS request'}
  foreach($property in $Request.PSObject.Properties.Name) {
    if($property -notin @('schema','id','enabled','rules','socksPort','healthMode')){throw 'Unsupported Smart DNS request field'}
  }
  if(-not $Request.enabled){return}
  $port=0
  if(-not [int]::TryParse([string]$Request.socksPort,[ref]$port) -or $port -lt 1024 -or $port -gt 65535 -or $Request.healthMode -notin @('off','warn','strict')){throw 'Invalid Smart DNS request settings'}
}
function Invoke-BezDnsWorker {
  $sid=Split-Path $Root -Leaf
  $expected=Join-Path (Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::CommonApplicationData)) 'BezVPN-SmartDNS') $sid
  if(-not [String]::Equals([IO.Path]::GetFullPath($Root),$expected,[StringComparison]::OrdinalIgnoreCase)){throw 'Smart DNS worker is outside its protected root'}
  foreach($path in @((Split-Path $Root),$Root,(Split-Path $Runtime),$Runtime,$OwnerPath,(Split-Path $Python),(Split-Path $SingBox),$Python,$SingBox,(Join-Path $Runtime 'compiler.py'))){Assert-BezDnsProtectedPath $path}
  $owner=Read-BezDnsJson $OwnerPath 16384
  if($owner.sid -cne $sid){throw 'Smart DNS owner does not match the protected root'}
  if ($owner.schema -ne 'bez.smartdns.owner.v1' -or $owner.sid -notmatch '^S-1-5-21-(?:[0-9]+-){3}[0-9]+$') { throw 'Invalid Smart DNS owner' }
  $requestPath=Join-Path $owner.appPath 'smart-dns-request.json'
  $journal=[pscustomobject]@{schema='bez.smartdns.journal.v1';entries=@()}
  if (Test-Path -LiteralPath $JournalPath) { $journal=Read-BezDnsJson $JournalPath 1048576 }
  if ($journal.schema -ne 'bez.smartdns.journal.v1') { throw 'Invalid DNS recovery journal' }
  # Only one account can own machine-wide DNS at a time.
  $mutex=[Threading.Mutex]::new($false,'Global\BezVPN-SmartDNS-v1')
  $acquired=$false;$child=$null;$outcome='off';$detail=$null;$public=$null
  try {
    try { $acquired=$mutex.WaitOne(0) } catch [Threading.AbandonedMutexException] { $acquired=$true }
    if (-not $acquired) { throw 'Smart DNS is already owned by another session' }
    $restored=Restore-BezDnsJournal $journal
    if ($restored.failed) { throw 'Previous DNS recovery is pending' }
    Stop-BezDnsOrphan
    if ($Recover) { return }
    $request=Read-BezDnsJson $requestPath
    Assert-BezDnsRequest $request
    if ($request.schema -ne 'bez.smartdns.request.v1' -or $request.enabled -isnot [bool] -or -not $request.enabled) { return }
    $port=0
    if (-not [int]::TryParse([string]$request.socksPort,[ref]$port) -or $port -lt 1024 -or $port -gt 65535) { throw 'Invalid Smart DNS upstream' }
    $upstreamReady=$false
    for($i=0;$i -lt 20;$i++){
      if(Test-BezDnsUpstream $port $owner.appPath $owner.sid){$upstreamReady=$true;break}
      Start-Sleep -Milliseconds 500
    }
    if(-not $upstreamReady){throw 'Owned Bez proxy is unavailable'}
    if (@(Get-NetTCPConnection -State Listen -LocalPort 53 -ErrorAction SilentlyContinue).Count -or @(Get-NetUDPEndpoint -LocalPort 53 -ErrorAction SilentlyContinue).Count) {
      throw 'DNS port 53 is already used by another application'
    }
    $policy=@{rules=$request.rules}|ConvertTo-Json -Depth 100 -Compress
    $compiled=Invoke-BezDnsPython (Join-Path $Runtime 'compiler.py') @('--platform','windows','--cache',(Join-Path $Root 'dns.db'),'--socks-port',[string]$port) $policy
    if(Test-Path -LiteralPath $Config){Assert-BezDnsProtectedPath $Config;Remove-Item -LiteralPath $Config -Force}
    New-BezDnsProtectedFile $Config ([Text.UTF8Encoding]::new($false).GetBytes($compiled))
    & $SingBox check -c $Config 2>&1 | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Smart DNS runtime rejected its configuration' }
    foreach($name in @('dns.db','sing-box.log','sing-box-err.log')) {
      $path=Join-Path $Root $name
      if(Test-Path -LiteralPath $path){Assert-BezDnsProtectedPath $path}else{New-BezDnsProtectedFile $path @()}
    }
    $child=Start-Process -FilePath $SingBox -ArgumentList @('run','-c',('"'+$Config+'"')) -WorkingDirectory (Split-Path $SingBox) -WindowStyle Hidden -PassThru -RedirectStandardOutput (Join-Path $Root 'sing-box.log') -RedirectStandardError (Join-Path $Root 'sing-box-err.log')
    Write-BezDnsJson (Join-Path $Root 'process.json') @{pid=$child.Id;startedAt=$child.StartTime.ToUniversalTime().ToString('o');executable=$SingBox}
    $ready=$false
    for ($i=0;$i -lt 10;$i++) { if (Test-BezDnsLocal $child) {$ready=$true;break};Start-Sleep -Milliseconds 500 }
    if (-not $ready) { throw 'Smart DNS did not start' }
    Invoke-BezDnsActivation $journal $request $child
    if ($request.healthMode -ne 'off') { $public=Get-BezDnsPublicHealth }
    if ($request.healthMode -eq 'strict' -and $public -and -not $public.ok) { throw 'Public HTTPS health check failed' }
    $outcome=if ($public -and -not $public.ok) {'warning'} else {'active'}
    Write-BezDnsJson $StatusPath @{schema='bez.smartdns.status.v1';state=$outcome;running=$true;request=$request.id;publicHealth=$public;updatedAt=[DateTime]::UtcNow.ToString('o')}
    $misses=0;$cycles=0
    while ($true) {
      Start-Sleep -Seconds 3
      $next=Read-BezDnsJson $requestPath
      Assert-BezDnsRequest $next
      if ($next.schema -ne 'bez.smartdns.request.v1' -or $next.enabled -isnot [bool] -or -not $next.enabled -or $next.id -ne $request.id) { break }
      if (-not (Test-BezDnsLocal $child) -or -not (Test-BezDnsUpstream $port $owner.appPath $owner.sid)) {$misses++} else {$misses=0}
      if ($misses -ge 2) { throw 'Local Smart DNS path stopped working' }
      Assert-BezDnsOwned $journal
      Add-BezDnsAdapters $journal
      $cycles++
      if ($cycles % 20 -eq 0 -and $request.healthMode -ne 'off') {
        $public=Get-BezDnsPublicHealth
        if (-not $public.ok -and $request.healthMode -eq 'strict') { throw 'Public HTTPS health check failed' }
        $outcome=if ($public.ok) {'active'} else {'warning'}
      }
      Write-BezDnsJson $StatusPath @{schema='bez.smartdns.status.v1';state=$outcome;running=$true;request=$request.id;publicHealth=$public;updatedAt=[DateTime]::UtcNow.ToString('o')}
    }
    $outcome='off'
  } catch { $outcome='error';$detail=$_.Exception.Message;$script:BezDnsWorkerFailed=$true }
  finally {
    if ($acquired) {
      # Restore DNS while the resolver is still present, then remove only our child.
      $restored=Complete-BezDnsShutdown $journal $child
      if ($restored.failed) {$outcome='recovery-pending';$detail='DNS restoration is pending';$script:BezDnsWorkerFailed=$true}
      Write-BezDnsJson $StatusPath @{schema='bez.smartdns.status.v1';state=$outcome;running=$false;detail=$detail;restoration=$restored;updatedAt=[DateTime]::UtcNow.ToString('o')}
      $mutex.ReleaseMutex()
    }
    $mutex.Dispose()
  }
}
Invoke-BezDnsWorker
if($script:BezDnsWorkerFailed){exit 1}
`;
const WINDOWS_SMART_DNS_CLIENT = String.raw`
${windowsSmartDnsFileSecurityPowerShell}
function Get-BezSmartDnsPaths {
  $sid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
  $root=Join-Path (Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::CommonApplicationData)) 'BezVPN-SmartDNS') $sid
  return @{Sid=$sid;Root=$root;Task=('BezVPN-SmartDNS-'+$sid);RecoveryTask=('BezVPN-SmartDNS-Recover-'+$sid);Request=(Join-Path $AppDir 'smart-dns-request.json');Runtime=(Join-Path (Join-Path $root 'releases') '__RUNTIME_ID__')}
}
function Get-BezSmartDnsState {
  $paths=Get-BezSmartDnsPaths
  $status=@{schema='bez.smartdns.status.v1';state='not-installed';running=$false;installed=$false}
  try {
    $receipt=Get-Content -LiteralPath (Join-Path $paths.Root 'installed.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    $status.installed=($receipt.runtimeId -eq '__RUNTIME_ID__' -and $receipt.workerSha256 -eq '__WORKER_SHA__' -and $receipt.compilerSha256 -eq '__COMPILER_SHA__')
    if (Test-Path -LiteralPath (Join-Path $paths.Root 'status.json')) {
      $data=Get-Content -LiteralPath (Join-Path $paths.Root 'status.json') -Raw -Encoding UTF8 | ConvertFrom-Json
      $fresh=([DateTime]::UtcNow - [DateTime]::Parse($data.updatedAt).ToUniversalTime()).TotalSeconds -lt 25
      foreach ($name in @('state','detail','publicHealth','restoration','updatedAt','request')) { $status[$name]=$data.$name }
      $status.running=[bool]$data.running -and $fresh
      if ($data.running -and -not $fresh) { $status.state='recovery-pending' }
    } elseif ($status.installed) { $status.state='off' }
  } catch {}
  return $status
}
function Write-BezSmartDnsRequest($Value) {
  $path=(Get-BezSmartDnsPaths).Request
  $next=$path+'.'+[Guid]::NewGuid().ToString('N')+'.tmp'
  try {
    $bytes=[Text.UTF8Encoding]::new($false).GetBytes(($Value|ConvertTo-Json -Depth 100 -Compress))
    $file=[IO.File]::Open($next,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try {$file.Write($bytes,0,$bytes.Length);$file.Flush($true)} finally {$file.Dispose()}
    if (Test-Path -LiteralPath $path) {[IO.File]::Replace($next,$path,[NullString]::Value)} else {[IO.File]::Move($next,$path)}
  } finally { if (Test-Path -LiteralPath $next) {Remove-Item -LiteralPath $next -Force} }
}
function Protect-BezSmartDnsDirectory([string]$Path) {New-BezDnsProtectedDirectory $Path}
function Get-BezSmartDnsArchive($Spec,[string]$Target) {
  New-BezDnsProtectedFile $Target @()
  Invoke-WebRequest -UseBasicParsing -Uri $Spec.url -OutFile $Target -TimeoutSec 120 -ErrorAction Stop
  Assert-BezDnsProtectedPath $Target
  if ((Get-FileHash -LiteralPath $Target -Algorithm SHA256).Hash.ToLowerInvariant() -cne $Spec.sha256) {
    Remove-Item -LiteralPath $Target -Force
    throw 'Smart DNS runtime checksum mismatch'
  }
}
function Install-BezSmartDnsRuntime([string]$ExpectedSid) {
  $identity=[Security.Principal.WindowsIdentity]::GetCurrent()
  if (-not ([Security.Principal.WindowsPrincipal]::new($identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Administrator rights are required for Smart DNS setup' }
  $paths=Get-BezSmartDnsPaths
  if ($ExpectedSid -and $paths.Sid -cne $ExpectedSid) { throw 'Use administrator approval for the same Windows user' }
  $arch=if ($env:PROCESSOR_ARCHITEW6432) {$env:PROCESSOR_ARCHITEW6432} else {$env:PROCESSOR_ARCHITECTURE}
  $key=switch ($arch.ToUpperInvariant()) {'AMD64' {'amd64'};'ARM64' {'arm64'};default {throw 'Smart DNS requires Windows x64 or ARM64'}}
  $pins=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('__RUNTIME_PINS__'))|ConvertFrom-Json
  if (Get-ScheduledTask -TaskName $paths.Task -ErrorAction SilentlyContinue | Where-Object {$_.State -eq 'Running'}) { throw 'Turn Smart DNS off before updating its runtime' }
  $parent=Split-Path $paths.Root
  Protect-BezSmartDnsDirectory $parent
  Protect-BezSmartDnsDirectory $paths.Root
  foreach ($entry in @(Get-ChildItem -LiteralPath $paths.Root -Recurse -Force -ErrorAction Stop)) {
    Assert-BezDnsProtectedPath $entry.FullName
  }
  Protect-BezSmartDnsDirectory (Join-Path $paths.Root 'releases')
  $stage=Join-Path (Join-Path $paths.Root 'releases') ('stage-'+[Guid]::NewGuid().ToString('N'))
  Protect-BezSmartDnsDirectory $stage
  try {
    Get-BezSmartDnsArchive $pins.$key.singBox (Join-Path $stage 'sing-box.zip')
    Get-BezSmartDnsArchive $pins.$key.python (Join-Path $stage 'python.zip')
    Expand-BezDnsProtectedArchive (Join-Path $stage 'sing-box.zip') (Join-Path $stage 'sing-box')
    Expand-BezDnsProtectedArchive (Join-Path $stage 'python.zip') (Join-Path $stage 'python')
    $box=Join-Path (Join-Path $stage 'sing-box') ('sing-box-'+$pins.singBoxVersion+'-windows-'+$key)
    if (-not (Test-Path -LiteralPath (Join-Path $box 'sing-box.exe')) -or -not (Test-Path -LiteralPath (Join-Path $stage 'python\python.exe'))) { throw 'Incomplete Smart DNS runtime archive' }
    & (Join-Path $box 'sing-box.exe') version | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Smart DNS executable cannot start' }
    & (Join-Path $stage 'python\python.exe') -I -c 'import sys; assert sys.version_info[:3] == (3,14,10)' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Smart DNS Python runtime cannot start' }
    # Publish a complete immutable runtime directory. Previous versions remain usable.
    Move-Item -LiteralPath $box -Destination (Join-Path $stage 'bin')
    Remove-Item -LiteralPath (Join-Path $stage 'sing-box.zip'),(Join-Path $stage 'python.zip') -Force
    Remove-Item -LiteralPath (Join-Path $stage 'sing-box') -Recurse -Force
    foreach ($entry in @(@('worker.ps1','__WORKER_B64__'),@('compiler.py','__COMPILER_B64__'),@('policy.py','__POLICY_B64__'))) {
      New-BezDnsProtectedFile (Join-Path $stage $entry[0]) ([Convert]::FromBase64String($entry[1]))
    }
    if (Test-Path -LiteralPath $paths.Runtime) {
      # A previous setup may have finished the verified runtime but not task registration.
      $relative=@(Get-ChildItem -LiteralPath $stage -File -Recurse | ForEach-Object {$_.FullName.Substring($stage.Length+1)})
      $existing=@(Get-ChildItem -LiteralPath $paths.Runtime -File -Recurse)
      foreach($entry in $existing){Assert-BezDnsProtectedPath $entry.FullName}
      if($relative.Count -ne $existing.Count){throw 'Existing Smart DNS runtime is incomplete'}
      foreach($name in $relative) {
        $left=Get-FileHash -LiteralPath (Join-Path $stage $name) -Algorithm SHA256
        $right=Get-FileHash -LiteralPath (Join-Path $paths.Runtime $name) -Algorithm SHA256
        if($left.Hash -cne $right.Hash){throw 'Existing Smart DNS runtime differs from verified files'}
      }
      Remove-Item -LiteralPath $stage -Recurse -Force
    } else {Move-Item -LiteralPath $stage -Destination $paths.Runtime}
    $owner=@{schema='bez.smartdns.owner.v1';sid=$paths.Sid;appPath=$AppDir}
    $ownerPath=Join-Path $paths.Root 'owner.json'
    if(Test-Path -LiteralPath $ownerPath){Assert-BezDnsProtectedPath $ownerPath;Remove-Item -LiteralPath $ownerPath -Force}
    New-BezDnsProtectedFile $ownerPath ([Text.UTF8Encoding]::new($false).GetBytes(($owner|ConvertTo-Json -Compress)))
    $exe=Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::System)) 'WindowsPowerShell\v1.0\powershell.exe'
    $arguments='-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "'+(Join-Path $paths.Runtime 'worker.ps1')+'"'
    $scheduler=New-Object -ComObject 'Schedule.Service'
    $scheduler.Connect()
    $folder=$scheduler.GetFolder('\')
    $descriptor='O:BAG:SYD:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGX;;;'+$paths.Sid+')'
    foreach($entry in @(@{name=$paths.Task;recover=$false},@{name=$paths.RecoveryTask;recover=$true})) {
      $existing=$null
      try{$existing=$folder.GetTask($entry.name)}catch{}
      if($existing) {
        $security=[Security.AccessControl.RawSecurityDescriptor]::new($existing.GetSecurityDescriptor(1))
        if($security.Owner.Value -notin @('S-1-5-18','S-1-5-32-544')){throw 'Smart DNS task name is owned by another principal'}
      }
      $definition=$scheduler.NewTask(0)
      $definition.Principal.UserId='SYSTEM';$definition.Principal.LogonType=5;$definition.Principal.RunLevel=1
      $definition.Settings.Enabled=$true;$definition.Settings.StartWhenAvailable=$true
      $definition.Settings.DisallowStartIfOnBatteries=$false;$definition.Settings.StopIfGoingOnBatteries=$false
      $definition.Settings.ExecutionTimeLimit='PT0S';$definition.Settings.MultipleInstances=2
      $definition.Settings.RestartCount=3;$definition.Settings.RestartInterval='PT1M'
      $action=$definition.Actions.Create(0)
      $action.Path=$exe;$action.Arguments=$arguments+$(if($entry.recover){' -Recover'}else{''})
      if($entry.recover){$trigger=$definition.Triggers.Create(8)}
      else{$trigger=$definition.Triggers.Create(9);$trigger.UserId=$paths.Sid;$trigger.Delay='PT15S'}
      $trigger.Enabled=$true
      # Owner and access descriptor are applied by Task Scheduler at creation.
      $null=$folder.RegisterTaskDefinition($entry.name,$definition,6,'SYSTEM',$null,5,$descriptor)
    }
    $receipt=@{schema='bez.smartdns.install.v1';runtimeId='__RUNTIME_ID__';workerSha256='__WORKER_SHA__';compilerSha256='__COMPILER_SHA__';singBox=$pins.singBoxVersion;python=$pins.pythonVersion}
    $receiptPath=Join-Path $paths.Root 'installed.json'
    if(Test-Path -LiteralPath $receiptPath){Assert-BezDnsProtectedPath $receiptPath;Remove-Item -LiteralPath $receiptPath -Force}
    New-BezDnsProtectedFile $receiptPath ([Text.UTF8Encoding]::new($false).GetBytes(($receipt|ConvertTo-Json -Compress)))
  } finally { if (Test-Path -LiteralPath $stage) {Remove-Item -LiteralPath $stage -Recurse -Force} }
}
function Get-BezSmartDnsSetupScript([string]$CurrentScript) {
  foreach($candidate in @($CurrentScript,$CliPath)) {
    if(-not $candidate -or -not (Test-Path -LiteralPath $candidate -PathType Leaf)){continue}
    try {
      Assert-BezCliCandidate $candidate
      if(-not [IO.File]::ReadAllText($candidate).Contains('__RUNTIME_ID__')){continue}
      return [IO.Path]::GetFullPath($candidate)
    } catch {}
  }
  throw 'No verified current installer is available for Smart DNS setup'
}
function Ensure-BezSmartDnsRuntime {
  if ((Get-BezSmartDnsState).installed) { return }
  $paths=Get-BezSmartDnsPaths
  $exe=Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::System)) 'WindowsPowerShell\v1.0\powershell.exe'
  $setupScript=Get-BezSmartDnsSetupScript $PSCommandPath
  $arguments='-NoProfile -ExecutionPolicy Bypass -File "'+$setupScript+'" smart-dns-setup '+$paths.Sid
  $process=Start-Process -FilePath $exe -ArgumentList $arguments -Verb RunAs -PassThru -Wait
  if ($process.ExitCode -ne 0 -or -not (Get-BezSmartDnsState).installed) { throw 'Smart DNS setup did not complete' }
}
function Stop-BezSmartDns {
  $paths=Get-BezSmartDnsPaths
  if (-not (Test-Path -LiteralPath $paths.Root)) { return }
  Write-BezSmartDnsRequest @{schema='bez.smartdns.request.v1';id=[Guid]::NewGuid().ToString('N');enabled=$false}
  for ($i=0;$i -lt 90;$i++) {
    $task=Get-ScheduledTask -TaskName $paths.Task -ErrorAction SilentlyContinue
    if (-not $task -or $task.State -ne 'Running') {
      $state=Get-BezSmartDnsState
      if ($state.state -eq 'recovery-pending' -or $state.running) {
        # Restarting this fixed root-owned worker runs recovery before any new request.
        Start-ScheduledTask -TaskName $paths.Task -ErrorAction Stop
      } else { return }
    }
    Start-Sleep -Milliseconds 500
  }
  throw 'Smart DNS is still restoring DNS; keep Bez running'
}
function Start-BezSmartDns([string]$HealthMode='warn') {
  if ($HealthMode -notin @('warn','strict','off')) { throw 'Invalid Smart DNS health policy' }
  $ports=Get-BezProxyPorts -Required
  if (-not (Test-BezProxyReady $ports)) { throw 'Owned Bez proxy is unavailable' }
  Stop-BezSmartDns
  Ensure-BezSmartDnsRuntime
  $paths=Get-BezSmartDnsPaths
  $python=Join-Path $paths.Runtime 'python\python.exe'
  $policyScript=Join-Path $paths.Runtime 'policy.py'
  # No global Python or package manager is required on the user's machine.
  $start=New-Object Diagnostics.ProcessStartInfo
  $start.FileName=$python;$start.Arguments='-I "'+$policyScript+'"'
  $start.UseShellExecute=$false;$start.CreateNoWindow=$true
  $start.RedirectStandardInput=$true;$start.RedirectStandardOutput=$true;$start.RedirectStandardError=$true
  $start.StandardOutputEncoding=[Text.Encoding]::UTF8;$start.StandardErrorEncoding=[Text.Encoding]::UTF8
  $process=[Diagnostics.Process]::Start($start)
  try {
    $out=$process.StandardOutput.ReadToEndAsync();$err=$process.StandardError.ReadToEndAsync()
    $payload=@{base=(Get-Content -LiteralPath $ConfigPath -Raw -Encoding UTF8|ConvertFrom-Json);seedDomains=@($BezHostsPolicy.domains)}
    $process.StandardInput.Write(($payload|ConvertTo-Json -Depth 100 -Compress));$process.StandardInput.Close()
    if (-not $process.WaitForExit(15000)) {try {$process.Kill()} catch {};throw 'Smart DNS compiler timed out'}
    if (-not $out.Wait(1000) -or -not $err.Wait(1000) -or $process.ExitCode -ne 0) {throw 'Smart DNS policy is invalid'}
    $policyObject=ConvertFrom-Json -InputObject $out.Result
  } finally {$process.Dispose()}
  $request=@{schema='bez.smartdns.request.v1';id=[Guid]::NewGuid().ToString('N');enabled=$true;socksPort=$ports.SocksPort;healthMode=$HealthMode;rules=$policyObject.rules}
  Write-BezSmartDnsRequest $request
  Start-ScheduledTask -TaskName $paths.Task -ErrorAction Stop
  for ($i=0;$i -lt 90;$i++) {
    $state=Get-BezSmartDnsState
    if ($state.running -and $state.request -eq $request.id) {return $state}
    if ($state.state -in @('error','recovery-pending') -and (Get-ScheduledTask -TaskName $paths.Task).State -ne 'Running') {throw 'Smart DNS failed; see its local diagnostics'}
    Start-Sleep -Milliseconds 500
  }
  Stop-BezSmartDns
  throw 'Smart DNS activation timed out'
}
`;

const policyPython = bezSmartDnsCorePython + String.raw`
import sys
raw=sys.stdin.buffer.read(4*1024*1024+1)
if len(raw)>4*1024*1024: raise ValueError("Smart DNS policy too large")
payload=json.loads(raw)
print(json.dumps({"rules":bez_smart_dns_rules(payload["base"],payload.get("runtime"),payload.get("seedDomains",[]))}))
`;

const sha256 = (contents: string): string => createHash("sha256").update(contents).digest("hex");

function windowsSmartDnsAssets() {
  const assets = {
    "worker.ps1": windowsSmartDnsWorkerPowerShell,
    "compiler.py": bezSmartDnsCompilerPython,
    "policy.py": policyPython,
  } as const;
  const digests = {
    "worker.ps1": sha256(assets["worker.ps1"]),
    "compiler.py": sha256(assets["compiler.py"]),
    "policy.py": sha256(assets["policy.py"]),
  } as const;
  const runtimeId = sha256(
    digests["worker.ps1"] + digests["compiler.py"] + assets["policy.py"] + JSON.stringify(WINDOWS_SMART_DNS_RUNTIME),
  ).slice(0, 24);
  return {assets, digests, runtimeId};
}

// Build-only data. Consumers must authenticate the containing release before
// trusting this manifest; hashes here are compatibility/integrity metadata.
export function windowsSmartDnsPackage(arch: string) {
  if (arch !== "amd64" && arch !== "arm64") throw new Error("unsupported Smart DNS package architecture");
  const {assets, digests, runtimeId} = windowsSmartDnsAssets();
  return {
    assets,
    manifest: {
      schema: "bez.smartdns.package.v1",
      arch,
      runtimeId,
      assets: digests,
      dependencies: WINDOWS_SMART_DNS_RUNTIME[arch],
      versions: {
        singBox: WINDOWS_SMART_DNS_RUNTIME.singBoxVersion,
        python: WINDOWS_SMART_DNS_RUNTIME.pythonVersion,
      },
    },
  };
}

export function windowsSmartDnsPowerShell(): string {
  const {assets, digests, runtimeId} = windowsSmartDnsAssets();
  return WINDOWS_SMART_DNS_CLIENT
    .replaceAll("__RUNTIME_ID__",runtimeId)
    .replaceAll("__WORKER_SHA__",digests["worker.ps1"])
    .replaceAll("__COMPILER_SHA__",digests["compiler.py"])
    .replaceAll("__RUNTIME_PINS__",Buffer.from(JSON.stringify(WINDOWS_SMART_DNS_RUNTIME)).toString("base64"))
    .replaceAll("__WORKER_B64__",Buffer.from(assets["worker.ps1"]).toString("base64"))
    .replaceAll("__COMPILER_B64__",Buffer.from(assets["compiler.py"]).toString("base64"))
    .replaceAll("__POLICY_B64__",Buffer.from(assets["policy.py"]).toString("base64"));
}
