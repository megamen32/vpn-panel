# Dot-sourced by the native smoke. Only a disposable hosted runner may redirect
# hostnames; the uploaded .exe itself is never changed.
function Initialize-InstallerCommandLine {
 if('BezInstallerCommandLine' -as [type]){return}
 Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class BezInstallerCommandLine {
 [DllImport("shell32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
 static extern IntPtr CommandLineToArgvW(string command,out int count);
 [DllImport("kernel32.dll")] static extern IntPtr LocalFree(IntPtr memory);
 public static string[] Parse(string command){
  if(String.IsNullOrWhiteSpace(command) || command.Length>32768 || command.IndexOf('\0')>=0)throw new ArgumentException("Invalid bounded Windows command line");
  int count;var memory=CommandLineToArgvW(command,out count);
  if(memory==IntPtr.Zero)throw new InvalidOperationException("Windows command-line parsing failed");
  try{
   if(count<1 || count>32)throw new ArgumentException("Unexpected Windows command-line argument count");
   var result=new string[count];
   for(int i=0;i<count;i++)result[i]=Marshal.PtrToStringUni(Marshal.ReadIntPtr(memory,i*IntPtr.Size));
   return result;
  }finally{LocalFree(memory);}
 }
}
'@
}
function Split-InstallerWindowsCommandLine([string]$Command){
 if(-not $IsWindows){throw 'Native Windows command-line parsing requires Windows'}
 Initialize-InstallerCommandLine
 return ,([BezInstallerCommandLine]::Parse($Command))
}
function Get-InstallerPathKey([string]$Path){
 if(-not [IO.Path]::IsPathFullyQualified($Path)){throw 'Installer registration requires an absolute path'}
 return [IO.Path]::GetFullPath($Path)
}
function Get-InstallerLauncherInvocation([string[]]$Tokens,[string]$ExpectedLauncher,[ValidateSet('startup','shortcut','removal')][string]$Mode){
 # Compare parsed arguments and literal Windows path identities. Wildcards and
 # raw substring matching mis-handle bracket characters and legal separators.
 [string[]]$tail=switch($Mode){'startup'{@('runtime','start')}'shortcut'{@('web')}'removal'{@('remove')}}
 if($Tokens.Count -ne (1+$tail.Count)){throw 'Installer launcher command has unexpected arguments'}
 $launcher=Get-InstallerPathKey $Tokens[0]
 if(-not [StringComparer]::OrdinalIgnoreCase.Equals($launcher,(Get-InstallerPathKey $ExpectedLauncher))){throw "Installer $Mode registration targets a different installed launcher: got '$launcher', expected '$(Get-InstallerPathKey $ExpectedLauncher)'"}
 for($i=0;$i -lt $tail.Count;$i++){
  if($Tokens[$i+1] -cne $tail[$i]){throw 'Installer launcher command has an unexpected native action'}
 }
 return [pscustomobject]@{launcher=$launcher;arguments=$tail;mode=$Mode}
}
function Save-InstallerRegistryValue([string]$Path,[string]$Name) {
 $key=[Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($Path)
 try {
  $present=$key -and ($key.GetValueNames() -contains $Name)
  # Keep native Byte[]/String[] values intact; a subexpression enumerates them.
  $value=$null;$kind=$null
  if($present){$value=$key.GetValue($Name,$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames);$kind=$key.GetValueKind($Name)}
  return [ordered]@{path=$Path;name=$Name;present=[bool]$present;value=$value;kind=$kind}
 }finally{if($key){$key.Dispose()}}
}
function Restore-InstallerRegistryValue($Saved) {
 $key=[Microsoft.Win32.Registry]::CurrentUser.CreateSubKey($Saved.path)
 try {if($Saved.present){$key.SetValue($Saved.name,$Saved.value,$Saved.kind)}else{$key.DeleteValue($Saved.name,$false)}}finally{$key.Dispose()}
 $actual=Save-InstallerRegistryValue $Saved.path $Saved.name
 Assert-True (($actual|ConvertTo-Json -Compress) -ceq ($Saved|ConvertTo-Json -Compress)) ('Registry value was not restored: '+$Saved.path+'\'+$Saved.name)
}
# The folder of the installed client. Its programs belong to this smoke and to
# nobody else.
function Get-InstallerAppRoot([string]$App) {
  return [IO.Path]::GetFullPath($App).TrimEnd([char[]]@([IO.Path]::DirectorySeparatorChar,[IO.Path]::AltDirectorySeparatorChar))+[IO.Path]::DirectorySeparatorChar
}
# Every process of the installed client, by PID and by the program it runs.
function Get-InstallerOwnedProcesses([string]$App) {
  $root=Get-InstallerAppRoot $App
  return @(Get-CimInstance Win32_Process | Where-Object {$_.ExecutablePath -and [IO.Path]::GetFullPath($_.ExecutablePath).StartsWith($root,[StringComparison]::OrdinalIgnoreCase)} | ForEach-Object {[pscustomobject]@{pid=[int]$_.ProcessId;executable=[string]$_.ExecutablePath;created=$_.CreationDate}})
}
# Stop the processes of the installed client and wait until they are really
# gone. The live identity of every program is proven again before the stop, so
# a pid that Windows gave to a stranger in the meantime is never touched. A
# program that is not ours is never stopped, and the ones that survive are
# returned, so the caller keeps the network isolation instead of claiming that
# the machine is clean.
function Stop-InstallerOwnedProcesses([string]$App,[object[]]$Processes,[scriptblock]$Stop,[scriptblock]$Alive,[scriptblock]$Verify,[int]$Seconds=20) {
  $root=Get-InstallerAppRoot $App
  foreach($process in @($Processes)){
   if(-not $process.executable){continue}
   $program=[IO.Path]::GetFullPath([string]$process.executable)
   if(-not $program.StartsWith($root,[StringComparison]::OrdinalIgnoreCase)){continue}
   if(-not (& $Verify $process)){continue}
   & $Stop ([int]$process.pid)
  }
  $deadline=[DateTime]::UtcNow.AddSeconds($Seconds)
  do{
   $remaining=@(& $Alive)
   if($remaining.Count -eq 0){break}
   Start-Sleep -Milliseconds 250
  }while([DateTime]::UtcNow -lt $deadline)
  $remaining=@(& $Alive)
  # Every program that is still alive is named, also one that the first look
  # did not see, so the caller never mistakes a leftover for a clean stop.
  $survivors=@(foreach($processId in $remaining){
   $known=@(@($Processes)|Where-Object {[int]$_.pid -eq [int]$processId})
   if($known){(''+$processId+' '+$known[0].executable)}else{(''+$processId+' not in the initial snapshot')}
  })
  return $survivors
}
# The identity of a live process is compared with the snapshot by its program
# and by the moment it started, so a reused pid never passes for one of ours.
function Test-InstallerOwnedProcessIdentity {
  param($Owned)
  $live=Get-CimInstance Win32_Process -Filter "ProcessId=$([int]$Owned.pid)" -ErrorAction SilentlyContinue
  return [bool]($live -and $live.ExecutablePath -and [IO.Path]::GetFullPath([string]$live.ExecutablePath) -ieq [IO.Path]::GetFullPath([string]$Owned.executable) -and $Owned.created -and $live.CreationDate -eq [DateTime]$Owned.created)
}
# The network of the machine before the smoke: the hosts file, the proxy and
# the start with Windows.
function Get-InstallerNetworkSnapshot([string]$Hosts,[string]$ProxyPath) {
  return [ordered]@{
   hosts=[IO.File]::ReadAllBytes($Hosts)
   proxy=@(foreach($name in @('ProxyEnable','ProxyServer','ProxyOverride','AutoConfigURL','AutoDetect')){Save-InstallerRegistryValue $ProxyPath $name})
   startup=Save-InstallerRegistryValue 'Software\Microsoft\Windows\CurrentVersion\Run' 'BezVPN'
  }
}
# Give the network back exactly as it was, also when the smoke failed. A client
# that is still running keeps the isolation of the fixture.
function Restore-InstallerNetworkSnapshot($Snapshot,[string]$Hosts,[scriptblock]$RestoreValue,[bool]$ClientsStopped=$true) {
 if(-not $ClientsStopped -or -not $Snapshot){return $false}
 $current=[IO.File]::ReadAllBytes($Hosts)
 if([Convert]::ToBase64String($current) -cne [Convert]::ToBase64String($Snapshot.hosts)){
  [IO.File]::WriteAllBytes($Hosts,$Snapshot.hosts)
  if(Get-Command Clear-DnsClientCache -ErrorAction SilentlyContinue){Clear-DnsClientCache}
 }
 foreach($saved in @($Snapshot.proxy)){& $RestoreValue $saved}
 if($Snapshot.startup){& $RestoreValue $Snapshot.startup}
 return $true
}
# Keep existing entries intact, including aliases on someone else's line.
function New-InstallerLoopbackHostsBlock([string]$Existing,[string[]]$Names) {
 $aliases=@(foreach($line in ($Existing -split '\r?\n')){
  $fields=(($line -split '#',2)[0].Trim() -split '\s+')
  if($fields.Count -gt 1){$fields[1..($fields.Count-1)]}
 })
 $block="`r`n# bez-nsis-acceptance-$([Guid]::NewGuid().ToString('N'))`r`n"
 foreach($name in $Names){
  Assert-True ($aliases -notcontains $name -and $aliases -notcontains ($name+'.')) "An installer fixture hostname already has a hosts override: $name"
  $block+="127.0.0.1 $name`r`n::1 $name`r`n"
 }
 return $block
}
function Copy-NativeInstallerDiagnostics([string]$App,[string]$Directory,[string[]]$Secrets) {
 if(-not (Test-Path -LiteralPath $App)){return}
 Assert-True (-not ((Get-Item -LiteralPath $App).Attributes -band [IO.FileAttributes]::ReparsePoint)) 'Native diagnostic parent must not be a reparse point'
 $names=@('tray-state.json','runtime-jobs/com.bezrabotnyi.bez-web.stdout.log','runtime-jobs/com.bezrabotnyi.bez-web.stderr.log','runtime-jobs/com.bezrabotnyi.bez-tray.stdout.log','runtime-jobs/com.bezrabotnyi.bez-tray.stderr.log')
 $files=@()
 foreach($name in $names){
  $source=Join-Path $App $name
  if(-not (Test-Path -LiteralPath $source)){continue}
  $parent=Get-Item -LiteralPath ([IO.Path]::GetDirectoryName($source))
  $item=Get-Item -LiteralPath $source
  Assert-True (-not ($parent.Attributes -band [IO.FileAttributes]::ReparsePoint) -and -not $item.PSIsContainer -and -not ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) 'Native diagnostic must be a regular allowlisted file'
  $limit=1048576;$size=[int][Math]::Min($item.Length,$limit);$bytes=[byte[]]::new($size)
  $stream=[IO.File]::Open($source,[IO.FileMode]::Open,[IO.FileAccess]::Read,([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
  try {
   $count=0
   while($count -lt $size){$n=$stream.Read($bytes,$count,$size-$count);if(-not $n){break};$count+=$n}
  }finally{$stream.Dispose()}
  $text=$Utf8.GetString($bytes,0,$count)
  if($item.Length -gt $limit){
   # Never export a partial credential at the read boundary.
   $line=$text.LastIndexOf([char]10);$text=if($line -ge 0){$text.Substring(0,$line)}else{''}
  }
  if($name -ceq 'tray-state.json'){
   Assert-True ($item.Length -le 1048576) 'Tray diagnostic is oversized'
   $record=$text|ConvertFrom-Json
   Assert-True ($record.schema -ceq 'bez.tray.state.v1' -and $record.renderer -ceq 'rust-win32') 'Tray diagnostic schema differs'
   # Export only native registration facts, never menus, profile names or API payloads.
   $text=$record|Select-Object schema,renderer,pid,observedAtMs,nativeIconRegistered,statusItemVisible,notificationAreaPresent,nativeWindow,notificationOperation,notificationFirstOperation,notificationAttempts,notificationAcceptedAttempts|ConvertTo-Json -Depth 6 -Compress
  }
  foreach($secret in @($Secrets|Where-Object {$_}|Sort-Object -Property Length -Descending)){
   $text=$text.Replace($secret,'[redacted]').Replace([Uri]::EscapeDataString($secret),'[redacted]')
  }
  $text=[regex]::Replace($text,'(?i)\b(?:https?|socks5?)://[^\s''"<>]+','[redacted url]')
  $text=[regex]::Replace($text,'(?i)\b(?:bearer|basic)\s+[^\s''"<>]+','[redacted authorization]')
  $text=[regex]::Replace($text,'(?i)\b(?:password|passwd|configToken|access_token|refresh_token|secret|uuid)\s*[:=]\s*["'']?[^,\s"''}]+','[redacted credential]')
  $text=[regex]::Replace($text,'[\x00-\x08\x0b\x0c\x0e-\x1f]','?')
  $truncated=$item.Length -gt $limit -or $text.Length -gt 16384
  if($text.Length -gt 16384){$text=$text.Substring(0,16384)}
  $files+=@{name=$name;text=$text;truncated=$truncated}
 }
 [void][IO.Directory]::CreateDirectory($Directory)
 Assert-True (-not ((Get-Item -LiteralPath $Directory).Attributes -band [IO.FileAttributes]::ReparsePoint)) 'Native diagnostic destination must not be a reparse point'
 [IO.File]::WriteAllText((Join-Path $Directory 'runtime-diagnostics.json'),(@{schema='bez.windows.native.diagnostics.v1';sourceCommit=$ExpectedCommit;platform=$ExpectedPlatform;files=$files}|ConvertTo-Json -Depth 6),$Utf8)
 return @($files|ForEach-Object {$_.name})
}
function Invoke-NativeInstallerAcceptance([string]$InstallerPath,[string]$PayloadDir,[string]$App,[string]$Directory) {
 Assert-True ($IsWindows -and $env:GITHUB_ACTIONS -ceq 'true' -and $env:RUNNER_ENVIRONMENT -ceq 'github-hosted') 'NSIS acceptance may alter only a disposable GitHub-hosted Windows runner'
 Write-SmokePhase 'installer-context-begin'
 $principal=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
 Write-SmokePhase 'installer-context-end'
 Assert-True ($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) 'NSIS acceptance needs the hosted runner administrator context for its owned hosts entry'
 Assert-True ((Split-Path -Leaf $App) -ceq 'BezVPN' -and -not (Test-Path -LiteralPath $App)) 'NSIS acceptance requires a fresh isolated LOCALAPPDATA/BezVPN'
 $InstallerPath=[IO.Path]::GetFullPath($InstallerPath)
 Assert-True (-not ((Get-Item -LiteralPath $InstallerPath).Attributes -band [IO.FileAttributes]::ReparsePoint)) 'Installer must be a regular built artifact'
 $artifact=Get-Content -LiteralPath ($InstallerPath+'.json') -Raw|ConvertFrom-Json
 $installerHash=(Get-FileHash -LiteralPath $InstallerPath -Algorithm SHA256).Hash.ToLowerInvariant()
 Assert-True ($artifact.sourceCommit -ceq $ExpectedCommit -and $artifact.version -ceq $ExpectedVersion -and $artifact.platform -ceq $ExpectedPlatform -and $artifact.sha256 -ceq $installerHash -and $artifact.size -eq (Get-Item -LiteralPath $InstallerPath).Length) 'NSIS bytes differ from the exact built artifact receipt'
 [void][IO.Directory]::CreateDirectory($Directory)
 $localAppData=Split-Path -Parent $App
 $work=Join-Path $localAppData '.nsis-fixture'
 [void][IO.Directory]::CreateDirectory($work)
 $hostname='vpn.example.com';$origin='https://'+$hostname
 # The production watcher starts immediately and can fall back to GitHub when
 # the fixture has no signed release. Keep it enabled, but keep the mutable
 # public channel off this runner for the duration of installer acceptance.
 # The fixture presents a certificate only for $hostname, not for GitHub.
 $loopbackNames=@($hostname,'github.com')
 $hosts=Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
 Assert-True (-not ((Get-Item -LiteralPath $hosts).Attributes -band [IO.FileAttributes]::ReparsePoint)) 'Hosts file must not be a reparse point'
 Write-SmokePhase 'installer-hosts-read-begin'
 $hostsBefore=[IO.File]::ReadAllBytes($hosts)
 Write-SmokePhase 'installer-hosts-read-end'
 Assert-True (-not ($hostsBefore.Length -ge 2 -and (($hostsBefore[0] -eq 255 -and $hostsBefore[1] -eq 254) -or ($hostsBefore[0] -eq 254 -and $hostsBefore[1] -eq 255)))) 'Unsupported hosts encoding'
 $hostsBlock=New-InstallerLoopbackHostsBlock ([IO.File]::ReadAllText($hosts)) $loopbackNames
 $names=@('LOCALAPPDATA','HTTP_PROXY','HTTPS_PROXY','ALL_PROXY','NO_PROXY')
 $environment=@{};foreach($name in $names){$environment[$name]=[Environment]::GetEnvironmentVariable($name,'Process')}
 $proxyPath='Software\Microsoft\Windows\CurrentVersion\Internet Settings'
 $proxy=@();foreach($name in @('ProxyEnable','ProxyServer','ProxyOverride','AutoConfigURL','AutoDetect')){$proxy+=Save-InstallerRegistryValue $proxyPath $name}
 foreach($name in @('DefaultConnectionSettings','SavedLegacySettings')){$proxy+=Save-InstallerRegistryValue ($proxyPath+'\Connections') $name}
 $startup=Save-InstallerRegistryValue 'Software\Microsoft\Windows\CurrentVersion\Run' 'BezVPN'
 $startupChoice=Save-InstallerRegistryValue 'Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run' 'BezVPN'
 $userPath=Save-InstallerRegistryValue 'Environment' 'Path'
 Write-SmokePhase 'installer-programs-folder-begin'
 $programs=[Environment]::GetFolderPath([Environment+SpecialFolder]::Programs)
 Write-SmokePhase 'installer-programs-folder-end'
 $shortcut=Join-Path $programs 'BezVPN.lnk'
 $shortcutBefore=if(Test-Path -LiteralPath $shortcut){[IO.File]::ReadAllBytes($shortcut)}else{$null}
 $result=[ordered]@{schema='bez.windows.nsis.acceptance.v1';sourceCommit=$ExpectedCommit;platform=$ExpectedPlatform;installerSha256=$installerHash;productionArtifactExecuted=$false;runtimePayloadUnchanged=$false;removalPassed=$false;oldNamesReplaced=$false;earlierClientReplaced=$false;invitationAccepted=$false;freshConfigurationDownloaded=$false;installedRuntimePassed=$false;installedTrayPassed=$false;desktopRegistrationPassed=$false;authenticatedHttpsPassed=$false;ownedProcessesStopped=$false;hostsRestored=$false;proxyRestored=$false;desktopRegistrationRestored=$false;temporaryTrustStore='LocalMachine\Root';temporaryTrustThumbprint=$null;temporaryTrustVerified=$false;temporaryTrustRemoved=$false;passed=$false}
 $errors=[Collections.Generic.List[string]]::new()
 $password=$null;$code=$null;$token=$null
 $fixture=$null;$fixtureOut=$null;$fixtureError=$null;$certificate=$null;$key=$null;$store=$null;$trustAddAttempted=$false
 $hostsOwned=$null;$clientsStopped=$true;$runtimeStopped=$true;$run=$null;$launched=$false;$proxyChanged=$false;$desktopMayExist=$false
 $bez=Join-Path $PayloadDir 'bezvpn.exe'
 try {
  # Reserve/check both fixture sockets and the desktop listener before starting
  # anything. No unrelated service is stopped to obtain these ports.
  $reservations=@()
  try {
   foreach($item in @(@([Net.IPAddress]::Loopback,443),@([Net.IPAddress]::IPv6Loopback,443),@([Net.IPAddress]::Loopback,28110))){
    $listener=[Net.Sockets.TcpListener]::new($item[0],$item[1]);$listener.Start();$reservations+=$listener
   }
  }finally{foreach($listener in $reservations){$listener.Stop()}}
  Write-SmokePhase 'installer-certificate-begin'
  $key=[Security.Cryptography.RSA]::Create(2048)
  Write-SmokePhase 'installer-certificate-end'
  $request=[Security.Cryptography.X509Certificates.CertificateRequest]::new(('CN='+$hostname),$key,[Security.Cryptography.HashAlgorithmName]::SHA256,[Security.Cryptography.RSASignaturePadding]::Pkcs1)
  $san=[Security.Cryptography.X509Certificates.SubjectAlternativeNameBuilder]::new();$san.AddDnsName($hostname)
  $request.CertificateExtensions.Add($san.Build())
  $request.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($true,$false,0,$true))
  $request.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509KeyUsageExtension]::new(([Security.Cryptography.X509Certificates.X509KeyUsageFlags]::DigitalSignature -bor [Security.Cryptography.X509Certificates.X509KeyUsageFlags]::KeyEncipherment -bor [Security.Cryptography.X509Certificates.X509KeyUsageFlags]::KeyCertSign),$true))
  $uses=[Security.Cryptography.OidCollection]::new();[void]$uses.Add([Security.Cryptography.Oid]::new('1.3.6.1.5.5.7.3.1'))
  $request.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]::new($uses,$true))
  $certificate=$request.CreateSelfSigned([DateTimeOffset]::UtcNow.AddMinutes(-5),[DateTimeOffset]::UtcNow.AddHours(1))
  # The guarded disposable admin runner can trust the exact fixture without a CurrentUser consent dialog.
  $store=[Security.Cryptography.X509Certificates.X509Store]::new('Root','LocalMachine')
  Write-SmokePhase 'installer-trust-open-begin'
  $store.Open([Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
  Write-SmokePhase 'installer-trust-open-end'
  Assert-True ($store.Certificates.Find([Security.Cryptography.X509Certificates.X509FindType]::FindByThumbprint,$certificate.Thumbprint,$false).Count -eq 0) 'Fresh installer certificate is already trusted; refusing to claim ownership'
  $trustAddAttempted=$true
  Write-SmokePhase 'installer-trust-add-begin'
  $store.Add($certificate)
  Write-SmokePhase 'installer-trust-add-end'
  $trusted=@($store.Certificates.Find([Security.Cryptography.X509Certificates.X509FindType]::FindByThumbprint,$certificate.Thumbprint,$false))
  Assert-True ($trusted.Count -eq 1 -and $trusted[0].GetRawCertDataString() -ceq $certificate.GetRawCertDataString()) 'Installer trust readback differs from the fresh certificate'
  $result.temporaryTrustVerified=$true;$result.temporaryTrustThumbprint=$certificate.Thumbprint
  $password=[Guid]::NewGuid().ToString('N');$pfx=Join-Path $work 'fixture.pfx'
  [IO.File]::WriteAllBytes($pfx,$certificate.Export([Security.Cryptography.X509Certificates.X509ContentType]::Pfx,$password))
  $letters='0123456789ABCDEFGHJKMNPQRSTVWXYZ'
  $code=-join(1..16|ForEach-Object {$letters[[Security.Cryptography.RandomNumberGenerator]::GetInt32($letters.Length)]})
  $token='bez-nsis-fixture-'+[Guid]::NewGuid().ToString('N')
  $ready=Join-Path $work 'ready.json';$audit=Join-Path $Directory 'https-requests.jsonl';$config=Join-Path $work 'fixture.json'
  Write-Json $config @{hostname=$hostname;runtime=$PayloadDir;package=$InstallerPath;pfx=$pfx;password=$password;code=$code;token=$token;ready=$ready;audit=$audit}
  $info=[Diagnostics.ProcessStartInfo]::new();$info.FileName=(Get-Command node.exe).Source;$info.UseShellExecute=$false;$info.CreateNoWindow=$true
  $info.RedirectStandardOutput=$true;$info.RedirectStandardError=$true
  [void]$info.ArgumentList.Add((Join-Path $PSScriptRoot 'fixtures/installer-site.mjs'));[void]$info.ArgumentList.Add($config)
  $fixture=[Diagnostics.Process]::new();$fixture.StartInfo=$info
  Assert-True ($fixture.Start()) 'Installer HTTPS fixture did not start'
  $fixtureOut=$fixture.StandardOutput.ReadToEndAsync();$fixtureError=$fixture.StandardError.ReadToEndAsync()
  $deadline=[DateTime]::UtcNow.AddSeconds(15)
  while(-not [IO.File]::Exists($ready)){
   if($fixture.HasExited){
    if(-not $fixtureError.Wait(5000)){throw 'Installer HTTPS fixture exited but stderr did not close within five seconds'}
    throw ('Installer HTTPS fixture exited: '+$fixtureError.Result)
   }
   if([DateTime]::UtcNow -gt $deadline){throw 'Installer HTTPS fixture was not ready'}
   Start-Sleep -Milliseconds 100
  }
  Write-SmokePhase 'installer-https-listener-begin'
  $listeners=@(Get-NetTCPConnection -State Listen -LocalPort 443)
  Write-SmokePhase 'installer-https-listener-end'
  Assert-True ($listeners.Count -eq 2 -and @($listeners|Where-Object {$_.OwningProcess -ne $fixture.Id -or $_.LocalAddress -notin @('127.0.0.1','::1')}).Count -eq 0) 'Installer fixture does not exclusively own the loopback HTTPS listeners'
  $env:LOCALAPPDATA=$localAppData
  foreach($name in @('HTTP_PROXY','HTTPS_PROXY','ALL_PROXY')){[Environment]::SetEnvironmentVariable($name,$null,'Process')}
  $env:NO_PROXY=$hostname+',127.0.0.1,localhost,::1'
  $proxyChanged=$true
  $registry=[Microsoft.Win32.Registry]::CurrentUser.CreateSubKey($proxyPath)
  try {$registry.SetValue('ProxyEnable',0,[Microsoft.Win32.RegistryValueKind]::DWord);$registry.SetValue('AutoDetect',0,[Microsoft.Win32.RegistryValueKind]::DWord);$registry.DeleteValue('AutoConfigURL',$false)}finally{$registry.Dispose()}
  foreach($saved in $proxy|Where-Object {$_.name -in @('DefaultConnectionSettings','SavedLegacySettings') -and $_.present}){
   Assert-True ($saved.kind -eq [Microsoft.Win32.RegistryValueKind]::Binary -and $saved.value.Length -ge 12) 'Unexpected WinINet connection settings'
   $bytes=[byte[]]$saved.value.Clone();[BitConverter]::GetBytes([uint32]1).CopyTo($bytes,8)
   $registry=[Microsoft.Win32.Registry]::CurrentUser.CreateSubKey($saved.path)
   try {$registry.SetValue($saved.name,$bytes,[Microsoft.Win32.RegistryValueKind]::Binary)}finally{$registry.Dispose()}
  }
  $hostsOwned=[byte[]]($hostsBefore+$Utf8.GetBytes($hostsBlock));[IO.File]::WriteAllBytes($hosts,$hostsOwned)
  Write-SmokePhase 'installer-dns-flush-begin'
  Clear-DnsClientCache
  Write-SmokePhase 'installer-dns-flush-end'
  Write-SmokePhase 'installer-dns-lookup-begin'
  foreach($name in $loopbackNames){
   $addresses=@([Net.Dns]::GetHostAddresses($name))
   Assert-True ($addresses.Count -gt 0 -and @($addresses|Where-Object {-not [Net.IPAddress]::IsLoopback($_)}).Count -eq 0) "Installer fixture hostname did not resolve exclusively to loopback: $name"
  }
  Write-SmokePhase 'installer-dns-lookup-end'
  $probe=Invoke-WebRequest -Uri ($origin+'/api/user/client-policy?schema=2') -NoProxy -SkipHttpErrorCheck -TimeoutSec 10
  Assert-True ($probe.StatusCode -eq 401) 'Local TLS fixture let a stranger in'
  # The site gives everybody the same file under a name of its own.
  $personal=Join-Path $work ('BezVPN-'+($code -replace '(.{4})(?=.)','$1-')+' (1).exe')
  Copy-Item -LiteralPath $InstallerPath -Destination $personal
  $clientsStopped=$false;$runtimeStopped=$false;$launched=$true;$desktopMayExist=$true
  $run=Invoke-PackedInstaller $personal 150
  Write-Json (Join-Path $Directory 'installer-run.json') $run
  Assert-True ($run.exitCode -eq 0 -and $run.processStopped -and $run.browserStopped) ('The packed installer did not finish: exit '+$run.exitCode+' '+$run.reason)
  $result.productionArtifactExecuted=$true;$result.invitationAccepted=$true
  $problem=Join-Path $App 'invitation-problem'
  Assert-True (-not (Test-Path -LiteralPath $problem)) ('The invitation did not work: '+$(if(Test-Path -LiteralPath $problem){[IO.File]::ReadAllText($problem)}))
  Assert-True ((Test-Path -LiteralPath (Join-Path $App 'config.json')) -and [IO.File]::ReadAllText((Join-Path $App 'auto-update')) -ceq "enabled=1`n") 'The installer did not load the servers or left updates off'
  $result.freshConfigurationDownloaded=$true
  $client=Get-Content -LiteralPath (Join-Path $App 'native-client.json') -Raw|ConvertFrom-Json
  Assert-True ($client.baseUrl -ceq $origin -and $client.configToken -ceq $token) 'Installed client did not consume authenticated provisioning'
  $state=Invoke-RestMethod -Uri 'http://127.0.0.1:28110/api/v1/state' -NoProxy -TimeoutSec 10
  Assert-True ($state.sourceCommit -ceq $ExpectedCommit -and $state.clientVersion -ceq $ExpectedVersion -and $state.runtimeEngine -ceq 'rust' -and $state.connection -ceq 'off') 'The package did not start the expected disconnected native API'
  $web=Get-Content -LiteralPath (Join-Path $App 'runtime-jobs/com.bezrabotnyi.bez-web.json') -Raw|ConvertFrom-Json
  Write-SmokePhase 'installer-api-listener-begin'
  $api=@(Get-NetTCPConnection -LocalAddress '127.0.0.1' -LocalPort 28110 -State Listen)
  Write-SmokePhase 'installer-api-listener-end'
  Assert-True ($api.Count -gt 0 -and @($api|Where-Object {$_.OwningProcess -ne $web.pid}).Count -eq 0) 'Installer API listener belongs to another process'
  $result.installedRuntimePassed=$true
  $tray=$null;$deadline=[DateTime]::UtcNow.AddSeconds(15)
  do {
   $inspection=Invoke-Bounded -File (Join-Path $PayloadDir 'bezvpn-tray.exe') -Arguments @('--inspect') -Seconds 5 -AllowFailure
   if($inspection.Code -eq 0){$tray=$inspection.Stdout|ConvertFrom-Json;break}
   Start-Sleep -Milliseconds 250
  }while([DateTime]::UtcNow -lt $deadline)
  Assert-True ($null -ne $tray -and $tray.renderer -ceq 'rust-win32' -and $tray.nativeIconRegistered -eq $true -and $tray.apiConnected -eq $true) 'The package did not start its native tray'
  $result.installedTrayPassed=$true
  $registered=Save-InstallerRegistryValue $startup.path $startup.name
  $registration=[ordered]@{schema='bez.windows.desktop.registration.v1';sourceCommit=$ExpectedCommit;platform=$ExpectedPlatform;phase='startup-observed';startupPresent=$registered.present;startupKind=[string]$registered.kind;startupArgumentCount=$null;startupCommand=$null;startupLauncher=$null;shortcutTarget=$null;shortcutArguments=$null;shortcutLauncher=$null;workingDirectory=$null;installedLauncherExecuted=$false;startupExecuted=$false}
  Write-Json (Join-Path $Directory 'desktop-registration.json') $registration
  Assert-True ($registered.present -and $registered.kind -eq [Microsoft.Win32.RegistryValueKind]::String -and $registered.value -is [string]) 'Installer startup registration is absent or not a command string'
  $expectedLauncher=Join-Path $App 'bin\bezvpnw.exe'
  $startupTokens=Split-InstallerWindowsCommandLine $registered.value
  $registration.startupArgumentCount=$startupTokens.Count;$registration.phase='startup-parsed';Write-Json (Join-Path $Directory 'desktop-registration.json') $registration
  $startupInvocation=Get-InstallerLauncherInvocation $startupTokens $expectedLauncher 'startup'
  $registration.startupCommand=[string]$registered.value;$registration.startupLauncher=$startupInvocation.launcher;$registration.phase='startup-validated';Write-Json (Join-Path $Directory 'desktop-registration.json') $registration
  $launcherFile=Get-Item -LiteralPath $startupInvocation.launcher
  Assert-True (-not $launcherFile.PSIsContainer -and -not ($launcherFile.Attributes -band [IO.FileAttributes]::ReparsePoint)) 'Installed launcher is not a regular file'
  $registeredPath=Save-InstallerRegistryValue $userPath.path $userPath.name
  $expectedBin=Get-InstallerPathKey (Join-Path $App 'bin')
  $binRegistered=@(([string]$registeredPath.value -split ';') | Where-Object {$_ -and [IO.Path]::IsPathFullyQualified($_)} | Where-Object {[StringComparer]::OrdinalIgnoreCase.Equals((Get-InstallerPathKey $_).TrimEnd('\'),$expectedBin.TrimEnd('\'))}).Count -gt 0
  Assert-True $binRegistered 'Installer did not register its exact CLI directory'
  Assert-True (Test-Path -LiteralPath $shortcut -PathType Leaf) 'Installer did not create its Start Menu shortcut'
  Write-SmokePhase 'installer-shortcut-com-begin'
  # WScript.Shell reads a link through the system code page and cannot show a
  # path with other letters, so the Unicode link object of the shell reads it.
  $shell=New-Object -ComObject Shell.Application;$link=$null
  Write-SmokePhase 'installer-shortcut-com-end'
  try {
   $link=$shell.NameSpace([string](Split-Path -Parent $shortcut)).ParseName((Split-Path -Leaf $shortcut)).GetLink
   $shortcutTokens=Split-InstallerWindowsCommandLine ('"'+$link.Path+'" '+$link.Arguments)
   $shortcutInvocation=Get-InstallerLauncherInvocation $shortcutTokens $expectedLauncher 'shortcut'
   Assert-True ([StringComparer]::OrdinalIgnoreCase.Equals((Get-InstallerPathKey $link.WorkingDirectory).TrimEnd('\'),(Get-InstallerPathKey $App).TrimEnd('\'))) 'Start Menu shortcut has another working directory'
   $iconPath='';[void]$link.GetIconLocation([ref]$iconPath)
   Assert-True ([StringComparer]::OrdinalIgnoreCase.Equals((Get-InstallerPathKey $iconPath),(Get-InstallerPathKey (Join-Path $App 'bez.ico')))) 'Start Menu shortcut has no Bez icon'
   Assert-True (Test-Path -LiteralPath $iconPath -PathType Leaf) 'The icon of the Start Menu shortcut is missing'
   # These values are exported only after every token has matched fixed flags,
   # native actions and the exact installed/system paths. No arbitrary Run or
   # shortcut command, arguments, or unrelated registry values are collected.
   $registration.shortcutTarget=[string]$link.Path;$registration.shortcutArguments=[string]$link.Arguments;$registration.shortcutLauncher=$shortcutInvocation.launcher;$registration.workingDirectory=[string]$link.WorkingDirectory;$registration.phase='shortcut-validated'
   Write-Json (Join-Path $Directory 'desktop-registration.json') $registration
  }finally{if($link){[void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($link)};[void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($shell)}
  $command=Join-Path $App 'bin\bezvpn.exe'
  $launcherIdentity=(Invoke-Bounded -File $command -Arguments @('runtime','identity','--json') -Seconds 15).Stdout|ConvertFrom-Json
  Assert-True ($launcherIdentity.sourceCommit -ceq $ExpectedCommit -and $launcherIdentity.version -ceq $ExpectedVersion -and $launcherIdentity.platform -ceq $ExpectedPlatform) 'The registered launcher did not execute the exact installed runtime'
  $registration.installedLauncherExecuted=$true;$registration.phase='launcher-identity-executed';Write-Json (Join-Path $Directory 'desktop-registration.json') $registration
  $oldCommand=(Invoke-Bounded -File (Join-Path $env:SystemRoot 'System32\cmd.exe') -Arguments @('/d','/c',(Join-Path $App 'bin\bez.cmd'),'runtime','identity','--json') -Seconds 15).Stdout|ConvertFrom-Json
  Assert-True ($oldCommand.sourceCommit -ceq $ExpectedCommit) 'The command of 1.4 does not work any more'
  [void](Invoke-Bounded -File $startupInvocation.launcher -Arguments $startupInvocation.arguments -Seconds 20)
  $startedState=Invoke-RestMethod -Uri 'http://127.0.0.1:28110/api/v1/state' -NoProxy -TimeoutSec 10
  Assert-True ($startedState.sourceCommit -ceq $ExpectedCommit -and $startedState.clientVersion -ceq $ExpectedVersion -and $startedState.runtimeEngine -ceq 'rust') 'The exact registered startup command did not leave the installed API ready'
  $registration.startupExecuted=$true;$registration.phase='startup-executed';Write-Json (Join-Path $Directory 'desktop-registration.json') $registration
  $result.desktopRegistrationPassed=$true
  # A client of 1.4 that has updated itself: its names stay until the next
  # start, and the person had switched that start off in the settings.
  Write-SmokePhase 'installer-old-names-begin'
  $off=[byte[]](3,0,0,0,1,2,3,4,5,6,7,8)
  foreach($old in @(@($startup.path,'powershell.exe -File bez.ps1 runtime start',[Microsoft.Win32.RegistryValueKind]::String),@($startupChoice.path,$off,[Microsoft.Win32.RegistryValueKind]::Binary))){
   $registry=[Microsoft.Win32.Registry]::CurrentUser.CreateSubKey($old[0])
   try{$registry.SetValue('Bez',$old[1],$old[2]);$registry.DeleteValue('BezVPN',$false)}finally{$registry.Dispose()}
  }
  $oldScript=Join-Path $App 'bin\bez.ps1';$oldMenu=Join-Path $programs 'Bez';$oldShortcut=Join-Path $oldMenu 'Bez.lnk'
  [void][IO.Directory]::CreateDirectory($oldMenu)
  Move-Item -LiteralPath $shortcut -Destination $oldShortcut
  [IO.File]::WriteAllText($oldScript,'exit 1',$Utf8)
  [void](Invoke-Bounded -File $command -Arguments @('runtime','start') -Seconds 30)
  $moved=Save-InstallerRegistryValue $startup.path $startup.name
  [void](Get-InstallerLauncherInvocation (Split-InstallerWindowsCommandLine $moved.value) $expectedLauncher 'startup')
  $choice=Save-InstallerRegistryValue $startupChoice.path $startupChoice.name
  Assert-True ($choice.present -and [Convert]::ToBase64String($choice.value) -ceq [Convert]::ToBase64String($off)) 'The new name starts with Windows although the person had switched it off'
  Assert-True (-not (Save-InstallerRegistryValue $startup.path 'Bez').present -and -not (Save-InstallerRegistryValue $startupChoice.path 'Bez').present) 'The start of 1.4 is left next to the new one'
  Assert-True ((Test-Path -LiteralPath $shortcut) -and -not (Test-Path -LiteralPath $oldMenu) -and -not (Test-Path -LiteralPath $oldScript)) 'The files of 1.4 are left next to the new ones'
  # Without the start with Windows: the shortcut that the person opens is enough.
  Remove-ItemProperty -LiteralPath ('HKCU:\'+$startup.path) -Name $startup.name
  [void][IO.Directory]::CreateDirectory($oldMenu);Move-Item -LiteralPath $shortcut -Destination $oldShortcut
  [IO.File]::WriteAllText($oldScript,'exit 1',$Utf8)
  [void](Invoke-Bounded -File $command -Arguments @('tray','start') -Seconds 30)
  Assert-True ((Test-Path -LiteralPath $shortcut) -and -not (Test-Path -LiteralPath $oldMenu) -and -not (Test-Path -LiteralPath $oldScript)) 'Opening the program does not replace the old shortcut'
  Assert-True (-not (Save-InstallerRegistryValue $startup.path $startup.name).present) 'The start with Windows came back although the person had removed it'
  $result.oldNamesReplaced=$true
  Write-SmokePhase 'installer-old-names-end'
  $requests=@(Get-Content -LiteralPath $audit|ForEach-Object {$_|ConvertFrom-Json})
  foreach($route in @('/join/CODE','/api/user/client-xray-config?mode=smart','/api/user/client-policy?schema=2')){
   Assert-True (@($requests|Where-Object {$_.path -ceq $route -and $_.status -eq 200 -and $_.authenticated -and $_.loopback -and $_.correctHost}).Count -gt 0) ('Actual installer omitted authenticated HTTPS request: '+$route)
  }
  $result.authenticatedHttpsPassed=$true
  Assert-True ((Get-FileHash -LiteralPath $InstallerPath -Algorithm SHA256).Hash.ToLowerInvariant() -ceq $installerHash) 'Acceptance changed the published installer bytes'
  $verifiedPayload=(Invoke-Bounded -File $bez -Arguments @('runtime','verify',$PayloadDir)).Stdout|ConvertFrom-Json
  Assert-True ($verifiedPayload.sourceCommit -ceq $ExpectedCommit -and $verifiedPayload.version -ceq $ExpectedVersion -and $verifiedPayload.platform -ceq $ExpectedPlatform) 'Acceptance changed the packaged runtime payload'
  $result.runtimePayloadUnchanged=$true
  Write-SmokePhase 'installer-browser-begin'
  [void](Invoke-Bounded -File $command -Arguments @('browser','install') -Seconds 20)
  $toldChrome='HKCU:\Software\Google\Chrome\NativeMessagingHosts\com.bezrabotnyi.bez.recovery'
  $chromeFile=[string](Get-Item -LiteralPath $toldChrome).GetValue('')
  Assert-True ($chromeFile -ieq (Join-Path $App 'browser-host.json')) ('Chrome was told another place: '+$chromeFile)
  $heard=(Invoke-Bounded -File (Get-Command node.exe).Source -Arguments @((Join-Path $PSScriptRoot 'fixtures\browser-host.mjs'),$chromeFile) -Seconds 25).Stdout|ConvertFrom-Json
  Assert-True ($heard.ok -eq $true -and $heard.id -ceq 'check') 'The client does not answer to the Chrome extension'
  $extension=(Invoke-Bounded -File $command -Arguments @('browser','status') -Seconds 20).Stdout|ConvertFrom-Json
  Assert-True ($extension.managed -eq $true -and $extension.extension.state -ceq 'works') ('The extension is not seen: '+($extension|ConvertTo-Json -Compress -Depth 5))
  Write-SmokePhase 'installer-browser-end'
  Write-SmokePhase 'installer-remove-begin'
  $entry='HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\BezVPN'
  $listed=Get-ItemProperty -LiteralPath $entry
  $removal=Split-InstallerWindowsCommandLine $listed.UninstallString
  Assert-True ($listed.DisplayName -ceq 'BezVPN') 'BezVPN is not in the list of installed programs'
  $removal=Get-InstallerLauncherInvocation $removal $expectedLauncher 'removal'
  [void](Invoke-Bounded -File $removal.launcher -Arguments $removal.arguments -Seconds 60)
  $runtimeStopped=$true
  $gone=@((Join-Path $App 'runtime'),(Join-Path $App 'bin'),(Join-Path $App 'bez.ico'),$shortcut,$entry,$toldChrome,$chromeFile)
  $deadline=[DateTime]::UtcNow.AddSeconds(30)
  do{$left=@($gone|Where-Object {Test-Path -LiteralPath $_});if($left.Count -eq 0){break};Start-Sleep -Milliseconds 500}while([DateTime]::UtcNow -lt $deadline)
  Assert-True ($left.Count -eq 0) ('The removal left '+($left -join ', '))
  Assert-True (-not (Save-InstallerRegistryValue $startup.path $startup.name).present) 'The removal left the start with Windows'
  Assert-True (-not (Save-InstallerRegistryValue $startupChoice.path $startupChoice.name).present) 'The removal left a choice about the start with Windows'
  Assert-True (-not (([string](Save-InstallerRegistryValue $userPath.path $userPath.name).value -split ';') -contains (Join-Path $App 'bin'))) 'The removal left the folder in Path'
  Assert-True (Test-Path -LiteralPath (Join-Path $App 'native-client.json') -PathType Leaf) 'The removal took the settings away'
  $result.removalPassed=$true
  Write-SmokePhase 'installer-remove-end'
  # The settings are still here, so this is how the script client had left them.
  Write-SmokePhase 'installer-earlier-client-begin'
  $runtimeStopped=$false
  Remove-Item -LiteralPath (Join-Path $App 'native-client.json') -Force
  [IO.File]::WriteAllText((Join-Path $App 'state'),"mode=all`n",$Utf8)
  [void][IO.Directory]::CreateDirectory((Join-Path $App 'bin'))
  [IO.File]::WriteAllText($oldScript,"param([string]`$Word)`nif(`$Word -ceq 'web-serve'){`$page=[Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,28110);`$page.Start();Start-Sleep -Seconds 600}",$Utf8)
  $windowsPowerShell=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
  $oldPage=Start-Process -FilePath $windowsPowerShell -ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-File',('"'+$oldScript+'"'),'web-serve') -WindowStyle Hidden -PassThru
  $deadline=[DateTime]::UtcNow.AddSeconds(20)
  while(@(Get-NetTCPConnection -LocalPort 28110 -State Listen -ErrorAction SilentlyContinue).Count -eq 0){Assert-True ([DateTime]::UtcNow -lt $deadline) 'The page of the earlier client did not start';Start-Sleep -Milliseconds 250}
  $next=Join-Path $work 'bez-next.ps1'
  $text=[IO.File]::ReadAllText((Join-Path $PSScriptRoot '..\rust\bez-panel-server\src\transition\bez-windows.ps1'))
  [IO.File]::WriteAllText($next,$text.Replace('__BEZ_SITE__',$origin).Replace('__BEZ_VERSION__',$ExpectedVersion).Replace('__BEZ_PERSONAL_TOKEN__',$token),$Utf8)
  [void](Invoke-Bounded -File $windowsPowerShell -Arguments @('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',$next,'install') -Seconds 180)
  $state=Invoke-RestMethod -Uri 'http://127.0.0.1:28110/api/v1/state' -NoProxy -TimeoutSec 10
  Assert-True ($state.sourceCommit -ceq $ExpectedCommit -and $state.connection -ceq 'off') 'The earlier client did not become the new one'
  Assert-True ($oldPage.HasExited -and -not (Test-Path -LiteralPath $oldScript)) 'The earlier client is still here'
  $client=Get-Content -LiteralPath (Join-Path $App 'native-client.json') -Raw|ConvertFrom-Json
  Assert-True ($client.configToken -ceq $token -and [IO.File]::ReadAllText((Join-Path $App 'state')) -cmatch 'mode=all') 'The earlier client lost its account or its settings'
  $result.earlierClientReplaced=$true
  Write-SmokePhase 'installer-earlier-client-end'
 }catch{$errors.Add($_.Exception.Message)}finally{
  Write-SmokePhase 'installer-cleanup-begin'
  try {
   if(Test-Path -LiteralPath (Join-Path $App 'runtime')){
    [void](Invoke-Bounded -File $bez -Arguments @('auto-update','off') -Seconds 10)
    [void](Invoke-Bounded -File $bez -Arguments @('runtime','stop') -Seconds 20)
    foreach($job in @(Get-ChildItem -LiteralPath (Join-Path $App 'runtime-jobs') -Filter '*.json' -ErrorAction SilentlyContinue)){
     $owned=Get-Content -LiteralPath $job.FullName -Raw|ConvertFrom-Json
     $running=Get-Process -Id $owned.pid -ErrorAction SilentlyContinue
     if($running -and $running.Path -and [IO.Path]::GetFullPath($running.Path) -ieq [IO.Path]::GetFullPath($owned.executable)){
      $errors.Add('Installer runtime survived stop: '+$owned.pid+' '+$owned.executable)
     }
    }
   }
  }catch{$errors.Add('Managed runtime cleanup: '+$_.Exception.Message)}
  try {
   # A program of the client that the managed stop did not reach is stopped by
   # its own identity, and its exit is confirmed before the machine is called
   # clean.
   Write-SmokePhase 'installer-cleanup-processes-begin'
   $ownedProcesses=@(Get-InstallerOwnedProcesses $App)
   $survivors=@(Stop-InstallerOwnedProcesses $App $ownedProcesses {param($processId) Stop-Process -Id $processId -Force -ErrorAction SilentlyContinue} { @(Get-InstallerOwnedProcesses $App|ForEach-Object {$_.pid}) } {param($owned) Test-InstallerOwnedProcessIdentity -Owned $owned})
   Write-SmokePhase 'installer-cleanup-processes-end'
   $result.ownedProcessSurvivors=$survivors
   if($survivors.Count){
    $errors.Add('An installed runtime process remains alive: '+($survivors -join '; '))
   } else {
    $runtimeStopped=$true
   }
  }catch{$errors.Add('Runtime cleanup: '+$_.Exception.Message)}
  try {
   $uiStopped=-not $launched -or ($run -and $run.processStopped -and $run.browserStopped)
   $clientsStopped=$runtimeStopped -and $uiStopped
   Assert-True $clientsStopped 'Installer, browser and runtime cleanup were not all independently confirmed; keep disposable runner isolated'
   $result.ownedProcessesStopped=$true
  }catch{$clientsStopped=$false;$errors.Add('Client cleanup proof: '+$_.Exception.Message)}
  try {
   $result.runtimeDiagnosticsCollected=@(Copy-NativeInstallerDiagnostics $App $Directory @($token,$code,$password))
  }catch{$errors.Add('Native runtime diagnostics could not be collected as bounded allowlisted records')}
  try {
   if($fixture -and -not $fixture.HasExited){$fixture.Kill($true);Assert-True ($fixture.WaitForExit(5000)) 'HTTPS fixture survived cleanup'}
   if($fixtureOut -and $fixtureOut.Wait(5000)){[IO.File]::WriteAllText((Join-Path $Directory 'fixture.stdout.log'),$fixtureOut.Result,$Utf8)}
   if($fixtureError -and $fixtureError.Wait(5000)){[IO.File]::WriteAllText((Join-Path $Directory 'fixture.stderr.log'),$fixtureError.Result,$Utf8)}
  }catch{$errors.Add('Fixture cleanup: '+$_.Exception.Message)}
  try {
   if($hostsOwned){
    Assert-True $clientsStopped 'Keep loopback isolation in place when owned clients cannot stop'
    Assert-True ([Convert]::ToBase64String([IO.File]::ReadAllBytes($hosts)) -ceq [Convert]::ToBase64String($hostsOwned)) 'Hosts changed concurrently; refusing to overwrite unrelated changes'
    Write-SmokePhase 'installer-cleanup-hosts-begin'
    [IO.File]::WriteAllBytes($hosts,$hostsBefore);Clear-DnsClientCache
    Write-SmokePhase 'installer-cleanup-hosts-end'
   }
   Assert-True ([Convert]::ToBase64String([IO.File]::ReadAllBytes($hosts)) -ceq [Convert]::ToBase64String($hostsBefore)) 'Hosts bytes were not restored'
   $result.hostsRestored=$true
  }catch{$errors.Add('Hosts cleanup: '+$_.Exception.Message)}
  try {
   if($proxyChanged){Assert-True $clientsStopped 'Keep proxy isolation when clients cannot stop';foreach($saved in $proxy){Restore-InstallerRegistryValue $saved}}
   $result.proxyRestored=$true
  }catch{$errors.Add('Proxy cleanup: '+$_.Exception.Message)}
  try {
   if($desktopMayExist){
    Restore-InstallerRegistryValue $startup
    Restore-InstallerRegistryValue $startupChoice
    [Environment]::SetEnvironmentVariable('Path',$(if($userPath.present){[string]$userPath.value}else{$null}),'User')
    Restore-InstallerRegistryValue $userPath
    if($null -ne $shortcutBefore){[IO.File]::WriteAllBytes($shortcut,$shortcutBefore)}elseif(Test-Path -LiteralPath $shortcut){Remove-Item -LiteralPath $shortcut -Force}
    if($null -ne $shortcutBefore){Assert-True ([Convert]::ToBase64String([IO.File]::ReadAllBytes($shortcut)) -ceq [Convert]::ToBase64String($shortcutBefore)) 'Start Menu shortcut bytes were not restored'}else{Assert-True (-not (Test-Path -LiteralPath $shortcut)) 'Owned Start Menu shortcut survived cleanup'}
   }
   $result.desktopRegistrationRestored=$true
  }catch{$errors.Add('Desktop registration cleanup: '+$_.Exception.Message)}
  try {
   if($trustAddAttempted){
    $trusted=@($store.Certificates.Find([Security.Cryptography.X509Certificates.X509FindType]::FindByThumbprint,$certificate.Thumbprint,$false))
    Assert-True ($trusted.Count -le 1 -and ($trusted.Count -eq 0 -or $trusted[0].GetRawCertDataString() -ceq $certificate.GetRawCertDataString())) 'Installer trust identity changed; refusing unrelated certificate removal'
    if($trusted.Count -eq 1){
     Write-SmokePhase 'installer-trust-remove-begin'
     $store.Remove($certificate)
     Write-SmokePhase 'installer-trust-remove-end'
    }
    Assert-True ($store.Certificates.Find([Security.Cryptography.X509Certificates.X509FindType]::FindByThumbprint,$certificate.Thumbprint,$false).Count -eq 0) 'Temporary certificate remains trusted'
   }
   $result.temporaryTrustRemoved=$true
  }catch{$errors.Add('Trust cleanup: '+$_.Exception.Message)}
  if($store){$store.Dispose()};if($certificate){$certificate.Dispose()};if($key){$key.Dispose()};if($fixture){$fixture.Dispose()}
  foreach($name in $names){[Environment]::SetEnvironmentVariable($name,$environment[$name],'Process')}
  $result.passed=$errors.Count -eq 0;$result.errors=$errors.ToArray()
  Write-Json (Join-Path $Directory 'installer-result.json') $result
 }
 if($errors.Count){throw ($errors -join '; ')}
 return $result
}
