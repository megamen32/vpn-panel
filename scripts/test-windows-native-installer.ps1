# Dot-sourced by the native smoke. Only a disposable hosted runner may redirect
# the package's production hostname; the uploaded .exe itself is never changed.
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
function Get-InstallerLauncherInvocation([string[]]$Tokens,[string]$ExpectedPowerShell,[string]$ExpectedLauncher,[ValidateSet('startup','shortcut')][string]$Mode){
 # Compare parsed arguments and literal Windows path identities. Wildcards and
 # raw substring matching mis-handle bracket characters and legal separators.
 [string[]]$tail=if($Mode -ceq 'startup'){@('runtime','start')}else{@('web')}
 if($Tokens.Count -ne (10+$tail.Count)){throw 'Installer launcher command has unexpected arguments'}
 $executable=Get-InstallerPathKey $Tokens[0]
 $launcher=Get-InstallerPathKey $Tokens[9]
 if(-not [StringComparer]::OrdinalIgnoreCase.Equals($executable,(Get-InstallerPathKey $ExpectedPowerShell))){throw "Installer $Mode registration targets a different PowerShell executable: got '$executable', expected '$(Get-InstallerPathKey $ExpectedPowerShell)'"}
 if(-not [StringComparer]::OrdinalIgnoreCase.Equals($launcher,(Get-InstallerPathKey $ExpectedLauncher))){throw "Installer $Mode registration targets a different installed launcher: got '$launcher', expected '$(Get-InstallerPathKey $ExpectedLauncher)'"}
 $flags=@('-NoLogo','-NoProfile','-NonInteractive','-WindowStyle','Hidden','-ExecutionPolicy','Bypass','-File')
 for($i=0;$i -lt $flags.Count;$i++){
  if(-not [StringComparer]::OrdinalIgnoreCase.Equals($Tokens[$i+1],$flags[$i])){throw 'Installer launcher command has an unexpected PowerShell option'}
 }
 for($i=0;$i -lt $tail.Count;$i++){
  if($Tokens[$i+10] -cne $tail[$i]){throw 'Installer launcher command has an unexpected native action'}
 }
 return [pscustomobject]@{executable=$executable;launcher=$launcher;arguments=@($Tokens[1..($Tokens.Count-1)]);mode=$Mode}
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
function Copy-InstallerFailureDiagnostic([string]$App,[string]$Directory) {
 $source=Join-Path $App 'setup-failure.json'
 if(-not (Test-Path -LiteralPath $source)){return $false}
 Assert-True (-not ((Get-Item -LiteralPath $App).Attributes -band [IO.FileAttributes]::ReparsePoint)) 'Setup diagnostic parent must not be a reparse point'
 $item=Get-Item -LiteralPath $source
 Assert-True (-not $item.PSIsContainer -and -not ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -and $item.Length -gt 0 -and $item.Length -le 4096) 'Setup diagnostic must be a bounded regular file'
 $bytes=[IO.File]::ReadAllBytes($source)
 Assert-True ($bytes.Length -eq $item.Length -and $bytes.Length -le 4096) 'Setup diagnostic changed during collection'
 # Validate the copied bytes before ConvertFrom-Json can collapse duplicate keys.
 Add-Type -AssemblyName System.Text.Json
 $inputStream=[IO.MemoryStream]::new($bytes,$false);$document=$null
 try {
  $document=[System.Text.Json.JsonDocument]::Parse($inputStream,[System.Text.Json.JsonDocumentOptions]::new())
  Assert-True ($document.RootElement.ValueKind -eq [System.Text.Json.JsonValueKind]::Object) 'Setup diagnostic must be one JSON object'
  $names=@($document.RootElement.EnumerateObject()|ForEach-Object {$_.Name}|Sort-Object)
  $hasNativeFailure=($names -join ',') -ceq 'exceptionType,hresult,nativeCommand,nativeExitCode,platform,schema,scriptLine,sourceCommit'
  Assert-True ($hasNativeFailure -or ($names -join ',') -ceq 'exceptionType,hresult,platform,schema,scriptLine,sourceCommit') 'Setup diagnostic contains unexpected, duplicate or unpaired fields'
 }finally{if($document){$document.Dispose()};$inputStream.Dispose()}
 $record=$Utf8.GetString($bytes)|ConvertFrom-Json
 Assert-True ($record.schema -is [string] -and $record.sourceCommit -is [string] -and $record.platform -is [string] -and $record.schema -ceq 'bez.windows.setup.failure.v1' -and $record.sourceCommit -ceq $ExpectedCommit -and $record.platform -ceq $ExpectedPlatform) 'Setup diagnostic release identity differs'
 Assert-True ($record.exceptionType -is [string] -and $record.exceptionType.Length -le 256 -and $record.exceptionType -cmatch '^[A-Za-z_][A-Za-z0-9_.+`]*$') 'Setup diagnostic exception type is invalid'
 Assert-True (($record.hresult -is [int] -or $record.hresult -is [long]) -and $record.hresult -ge [int]::MinValue -and $record.hresult -le [int]::MaxValue -and ($record.scriptLine -is [int] -or $record.scriptLine -is [long]) -and $record.scriptLine -ge 0 -and $record.scriptLine -le 1000000) 'Setup diagnostic error metadata is invalid'
 if($hasNativeFailure){
  Assert-True ($record.nativeCommand -is [string] -and @('runtime','profile','policy-sync','auto-update') -ccontains $record.nativeCommand -and ($record.nativeExitCode -is [int] -or $record.nativeExitCode -is [long]) -and $record.nativeExitCode -ge [int]::MinValue -and $record.nativeExitCode -le [int]::MaxValue) 'Setup diagnostic native failure metadata is invalid'
 }
 $destination=Join-Path $Directory 'setup-failure.json'
 $stream=[IO.File]::Open($destination,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
 try{$stream.Write($bytes,0,$bytes.Length)}finally{$stream.Dispose()}
 return $true
}
function Copy-NativeInstallerDiagnostics([string]$App,[string]$Directory,[string[]]$Secrets) {
 if(-not (Test-Path -LiteralPath $App)){return}
 Assert-True (-not ((Get-Item -LiteralPath $App).Attributes -band [IO.FileAttributes]::ReparsePoint)) 'Native diagnostic parent must not be a reparse point'
 $names=@('native-command.json','native-install.json','setup-progress.json','tray-state.json','runtime-jobs/com.bezrabotnyi.bez-web.stdout.log','runtime-jobs/com.bezrabotnyi.bez-web.stderr.log','runtime-jobs/com.bezrabotnyi.bez-tray.stdout.log','runtime-jobs/com.bezrabotnyi.bez-tray.stderr.log')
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
  if($name -ceq 'native-command.json'){
   Assert-True ($item.Length -le 16384) 'Native command diagnostic is oversized'
   $record=$text|ConvertFrom-Json
   Assert-True (($record.PSObject.Properties.Name|Sort-Object) -join ',' -ceq 'command,nativeExitCode,observedAt,operation,output,phase,platform,schema,sourceCommit') 'Native command diagnostic fields differ'
   Assert-True ($record.schema -ceq 'bez.windows.native.command.v1' -and $record.sourceCommit -ceq $ExpectedCommit -and $record.platform -ceq $ExpectedPlatform) 'Native command diagnostic release identity differs'
  }
  if($name -ceq 'native-install.json'){
   Assert-True ($item.Length -le 4096) 'Native install receipt is oversized'
   $record=$text|ConvertFrom-Json
   Assert-True (($record.PSObject.Properties.Name|Sort-Object) -join ',' -ceq 'configurationDownloaded,desktopStarted,installedAt,platform,schema,sourceCommit,version') 'Native install receipt fields differ'
   Assert-True ($record.schema -ceq 'bez.windows.install.v1' -and $record.sourceCommit -ceq $ExpectedCommit -and $record.platform -ceq $ExpectedPlatform) 'Native install receipt release identity differs'
   $text=$record|Select-Object schema,sourceCommit,platform,desktopStarted,configurationDownloaded|ConvertTo-Json -Compress
  }
  if($name -ceq 'setup-progress.json'){
   Assert-True ($item.Length -le 4096) 'Setup progress receipt is oversized'
   $record=$text|ConvertFrom-Json
   Assert-True (($record.PSObject.Properties.Name|Sort-Object) -join ',' -ceq 'nativeProcessId,phase,platform,processId,schema,sourceCommit,stderrCompleted,stdoutCompleted') 'Setup progress receipt fields differ'
   Assert-True ($record.schema -ceq 'bez.windows.setup.progress.v1' -and $record.sourceCommit -ceq $ExpectedCommit -and $record.platform -ceq $ExpectedPlatform) 'Setup progress receipt release identity differs'
   Assert-True (@('native-started','native-exited','native-output-drained','install-returned') -ccontains $record.phase -and $record.stdoutCompleted -is [bool] -and $record.stderrCompleted -is [bool]) 'Setup progress stage differs'
   Assert-True (($record.processId -is [int] -or $record.processId -is [long]) -and $record.processId -gt 0 -and $record.processId -le [int]::MaxValue -and ($record.nativeProcessId -is [int] -or $record.nativeProcessId -is [long]) -and $record.nativeProcessId -ge 0 -and $record.nativeProcessId -le [int]::MaxValue) 'Setup progress process identity differs'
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
 $activation=Join-Path (Split-Path -Parent $InstallerPath) 'activation.bezactivation'
 Assert-True (-not (Test-Path -LiteralPath $activation)) 'An activation sidecar already exists beside the built installer'
 $hosts=Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
 Assert-True (-not ((Get-Item -LiteralPath $hosts).Attributes -band [IO.FileAttributes]::ReparsePoint)) 'Hosts file must not be a reparse point'
 Write-SmokePhase 'installer-hosts-read-begin'
 $hostsBefore=[IO.File]::ReadAllBytes($hosts)
 Write-SmokePhase 'installer-hosts-read-end'
 Assert-True (-not ([IO.File]::ReadAllText($hosts) -match '(?im)^[^#\r\n]*\bvpn\.example\.com\b')) 'The application hostname already has a hosts override'
 Assert-True (-not ($hostsBefore.Length -ge 2 -and (($hostsBefore[0] -eq 255 -and $hostsBefore[1] -eq 254) -or ($hostsBefore[0] -eq 254 -and $hostsBefore[1] -eq 255)))) 'Unsupported hosts encoding'
 $names=@('LOCALAPPDATA','HTTP_PROXY','HTTPS_PROXY','ALL_PROXY','NO_PROXY')
 $environment=@{};foreach($name in $names){$environment[$name]=[Environment]::GetEnvironmentVariable($name,'Process')}
 $proxyPath='Software\Microsoft\Windows\CurrentVersion\Internet Settings'
 $proxy=@();foreach($name in @('ProxyEnable','ProxyServer','ProxyOverride','AutoConfigURL','AutoDetect')){$proxy+=Save-InstallerRegistryValue $proxyPath $name}
 foreach($name in @('DefaultConnectionSettings','SavedLegacySettings')){$proxy+=Save-InstallerRegistryValue ($proxyPath+'\Connections') $name}
 $startup=Save-InstallerRegistryValue 'Software\Microsoft\Windows\CurrentVersion\Run' 'Bez'
 $userPath=Save-InstallerRegistryValue 'Environment' 'Path'
 Write-SmokePhase 'installer-programs-folder-begin'
 $programs=Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::Programs)) 'Bez'
 Write-SmokePhase 'installer-programs-folder-end'
 $programsExisted=Test-Path -LiteralPath $programs
 if($programsExisted){Assert-True (-not ((Get-Item -LiteralPath $programs).Attributes -band [IO.FileAttributes]::ReparsePoint)) 'Start Menu directory must not be a reparse point'}
 $shortcut=Join-Path $programs 'Bez.lnk'
 $shortcutBefore=if(Test-Path -LiteralPath $shortcut){[IO.File]::ReadAllBytes($shortcut)}else{$null}
 $result=[ordered]@{schema='bez.windows.nsis.acceptance.v1';sourceCommit=$ExpectedCommit;platform=$ExpectedPlatform;installerSha256=$installerHash;productionArtifactExecuted=$false;runtimePayloadUnchanged=$false;removalPassed=$false;activationAccepted=$false;freshConfigurationDownloaded=$false;installedRuntimePassed=$false;installedTrayPassed=$false;desktopRegistrationPassed=$false;authenticatedHttpsPassed=$false;ownedProcessesStopped=$false;hostsRestored=$false;proxyRestored=$false;desktopRegistrationRestored=$false;temporaryTrustStore='LocalMachine\Root';temporaryTrustThumbprint=$null;temporaryTrustVerified=$false;temporaryTrustRemoved=$false;setupFailureDiagnosticCollected=$false;passed=$false}
 $errors=[Collections.Generic.List[string]]::new()
 $password=$null;$grant=$null;$token=$null
 $fixture=$null;$fixtureOut=$null;$fixtureError=$null;$certificate=$null;$key=$null;$store=$null;$trustAddAttempted=$false
 $hostsOwned=$null;$activationOwned=$false;$clientsStopped=$true;$runtimeStopped=$true;$uiLaunched=$false;$uiReceipt=$null;$proxyChanged=$false;$desktopMayExist=$false
 $bez=Join-Path $PayloadDir 'bez.exe'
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
  $nonce=[byte[]]::new(16);[Security.Cryptography.RandomNumberGenerator]::Fill($nonce)
  $grant='bezwin1.1.'+[DateTimeOffset]::UtcNow.AddMinutes(30).ToUnixTimeSeconds()+'.'+[Convert]::ToBase64String($nonce).TrimEnd('=').Replace('+','-').Replace('/','_')+'.'+[Guid]::NewGuid().ToString('N')+[Guid]::NewGuid().ToString('N')
  $token='bez-nsis-fixture-'+[Guid]::NewGuid().ToString('N')
  $ready=Join-Path $work 'ready.json';$audit=Join-Path $Directory 'https-requests.jsonl';$config=Join-Path $work 'fixture.json'
  Write-Json $config @{hostname=$hostname;runtime=$PayloadDir;pfx=$pfx;password=$password;grant=$grant;token=$token;ready=$ready;audit=$audit}
  $info=[Diagnostics.ProcessStartInfo]::new();$info.FileName=(Get-Command node.exe).Source;$info.UseShellExecute=$false;$info.CreateNoWindow=$true
  $info.RedirectStandardOutput=$true;$info.RedirectStandardError=$true
  [void]$info.ArgumentList.Add((Join-Path $PSScriptRoot 'fixtures/windows-native-installer-server.mjs'));[void]$info.ArgumentList.Add($config)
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
  $entry="`r`n# bez-nsis-acceptance-$([Guid]::NewGuid().ToString('N'))`r`n127.0.0.1 $hostname`r`n::1 $hostname`r`n"
  $hostsOwned=[byte[]]($hostsBefore+$Utf8.GetBytes($entry));[IO.File]::WriteAllBytes($hosts,$hostsOwned)
  Write-SmokePhase 'installer-dns-flush-begin'
  Clear-DnsClientCache
  Write-SmokePhase 'installer-dns-flush-end'
  Write-SmokePhase 'installer-dns-lookup-begin'
  $addresses=@([Net.Dns]::GetHostAddresses($hostname))
  Write-SmokePhase 'installer-dns-lookup-end'
  Assert-True ($addresses.Count -gt 0 -and @($addresses|Where-Object {-not [Net.IPAddress]::IsLoopback($_)}).Count -eq 0) 'Installer hostname did not resolve exclusively to loopback'
  $probe=Invoke-WebRequest -Uri ($origin+'/install/bez-windows?format=native') -NoProxy -SkipHttpErrorCheck -TimeoutSec 10
  Assert-True ($probe.StatusCode -eq 401) 'Local TLS fixture did not reject missing activation authentication'
  # Exercise the installer's actual PowerShell 5.1 TLS/default-proxy path too.
  $preflight=Join-Path $work 'powershell51-preflight.ps1'
  $preflightSource=@'
param([string]$Origin)
$ErrorActionPreference='Stop'
[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
try {
 [void](Invoke-RestMethod -UseBasicParsing -TimeoutSec 10 -MaximumRedirection 0 -Uri ($Origin+'/install/bez-windows?format=native'))
 throw 'Unauthenticated native installer preflight unexpectedly succeeded'
}catch {
 if($_.Exception.Response -and [int]$_.Exception.Response.StatusCode -eq 401){Write-Output '401'}else{throw}
}
'@
  [IO.File]::WriteAllText($preflight,$preflightSource,$Utf8)
  $probeShell=Join-Path $env:SystemRoot 'Sysnative\WindowsPowerShell\v1.0\powershell.exe'
  if(-not (Test-Path -LiteralPath $probeShell)){$probeShell=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'}
  $beforeProbe=@(Get-Content -LiteralPath $audit).Count
  $nativeProbe=Invoke-Bounded -File $probeShell -Arguments @('-NoLogo','-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',$preflight,'-Origin',$origin) -Seconds 15
  $probeRequests=@(Get-Content -LiteralPath $audit|ForEach-Object {$_|ConvertFrom-Json})
  Assert-True ($nativeProbe.Stdout.Trim() -ceq '401' -and $probeRequests.Count -gt $beforeProbe -and $probeRequests[-1].status -eq 401 -and $probeRequests[-1].loopback -and $probeRequests[-1].correctHost) 'Native PowerShell installer preflight did not reach the owned HTTPS fixture'
  Write-Json $activation @{platform=$ExpectedPlatform;grant=$grant};$activationOwned=$true
  $uiReceipt=Join-Path $Directory 'installer-ui.json'
  $clientsStopped=$false;$runtimeStopped=$false;$uiLaunched=$true;$desktopMayExist=$true
  [void](Invoke-Bounded -File (Join-Path $PSHOME 'pwsh.exe') -Arguments @('-NoLogo','-NoProfile','-NonInteractive','-File',(Join-Path $PSScriptRoot 'fixtures/windows-native-installer-ui.ps1'),'-Installer',$InstallerPath,'-Receipt',$uiReceipt,'-WindowTitle','Установка Bez','-ButtonText','Установить и подключить') -Seconds 180)
  $ui=Get-Content -LiteralPath $uiReceipt -Raw|ConvertFrom-Json
  Assert-True ($ui.passed -and $ui.activationAccepted -and $ui.installButtonClicked -and $ui.installerExitCode -eq 0 -and $ui.ownedInstallerProcessesStopped -and $ui.ownedBrowserProcessesStopped) 'Actual installer UI acceptance did not complete'
  $result.productionArtifactExecuted=$true;$result.activationAccepted=$true
  $installed=Get-Content -LiteralPath (Join-Path $App 'native-install.json') -Raw|ConvertFrom-Json
  Assert-True ($installed.sourceCommit -ceq $ExpectedCommit -and $installed.version -ceq $ExpectedVersion -and $installed.platform -ceq $ExpectedPlatform -and $installed.desktopStarted -and $installed.configurationDownloaded) 'Real package did not complete a fresh native desktop installation'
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
   $inspection=Invoke-Bounded -File (Join-Path $PayloadDir 'bez-tray.exe') -Arguments @('--inspect') -Seconds 5 -AllowFailure
   if($inspection.Code -eq 0){$tray=$inspection.Stdout|ConvertFrom-Json;break}
   Start-Sleep -Milliseconds 250
  }while([DateTime]::UtcNow -lt $deadline)
  Assert-True ($null -ne $tray -and $tray.renderer -ceq 'rust-win32' -and $tray.nativeIconRegistered -eq $true -and $tray.apiConnected -eq $true) 'The package did not start its native tray'
  $result.installedTrayPassed=$true
  $registered=Save-InstallerRegistryValue $startup.path $startup.name
  $registration=[ordered]@{schema='bez.windows.desktop.registration.v1';sourceCommit=$ExpectedCommit;platform=$ExpectedPlatform;phase='startup-observed';startupPresent=$registered.present;startupKind=[string]$registered.kind;startupArgumentCount=$null;startupCommand=$null;startupLauncher=$null;shortcutTarget=$null;shortcutArguments=$null;shortcutLauncher=$null;workingDirectory=$null;installedLauncherExecuted=$false;startupExecuted=$false}
  Write-Json (Join-Path $Directory 'desktop-registration.json') $registration
  Assert-True ($registered.present -and $registered.kind -eq [Microsoft.Win32.RegistryValueKind]::String -and $registered.value -is [string]) 'Installer startup registration is absent or not a command string'
  $expectedPowerShell=Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::System)) 'WindowsPowerShell\v1.0\powershell.exe'
  $expectedLauncher=Join-Path $App 'bin\bez.ps1'
  $startupTokens=Split-InstallerWindowsCommandLine $registered.value
  $registration.startupArgumentCount=$startupTokens.Count;$registration.phase='startup-parsed';Write-Json (Join-Path $Directory 'desktop-registration.json') $registration
  $startupInvocation=Get-InstallerLauncherInvocation $startupTokens $expectedPowerShell $expectedLauncher 'startup'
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
   $shortcutInvocation=Get-InstallerLauncherInvocation $shortcutTokens $expectedPowerShell $expectedLauncher 'shortcut'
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
  $launcherIdentity=(Invoke-Bounded -File $startupInvocation.executable -Arguments (@($startupInvocation.arguments[0..8])+@('runtime','identity','--json')) -Seconds 15).Stdout|ConvertFrom-Json
  Assert-True ($launcherIdentity.sourceCommit -ceq $ExpectedCommit -and $launcherIdentity.version -ceq $ExpectedVersion -and $launcherIdentity.platform -ceq $ExpectedPlatform) 'The registered launcher did not execute the exact installed runtime'
  $registration.installedLauncherExecuted=$true;$registration.phase='launcher-identity-executed';Write-Json (Join-Path $Directory 'desktop-registration.json') $registration
  [void](Invoke-Bounded -File $startupInvocation.executable -Arguments $startupInvocation.arguments -Seconds 20)
  $startedState=Invoke-RestMethod -Uri 'http://127.0.0.1:28110/api/v1/state' -NoProxy -TimeoutSec 10
  Assert-True ($startedState.sourceCommit -ceq $ExpectedCommit -and $startedState.clientVersion -ceq $ExpectedVersion -and $startedState.runtimeEngine -ceq 'rust') 'The exact registered startup command did not leave the installed API ready'
  $registration.startupExecuted=$true;$registration.phase='startup-executed';Write-Json (Join-Path $Directory 'desktop-registration.json') $registration
  $result.desktopRegistrationPassed=$true
  $requests=@(Get-Content -LiteralPath $audit|ForEach-Object {$_|ConvertFrom-Json})
  foreach($route in @('/install/bez-windows?format=native','/api/user/client-xray-config?mode=smart','/api/user/client-policy?schema=2')){
   Assert-True (@($requests|Where-Object {$_.path -ceq $route -and $_.status -eq 200 -and $_.authenticated -and $_.loopback -and $_.correctHost}).Count -gt 0) ('Actual installer omitted authenticated HTTPS request: '+$route)
  }
  $result.authenticatedHttpsPassed=$true
  Assert-True ((Get-FileHash -LiteralPath $InstallerPath -Algorithm SHA256).Hash.ToLowerInvariant() -ceq $installerHash) 'Acceptance changed the published installer bytes'
  $verifiedPayload=(Invoke-Bounded -File $bez -Arguments @('runtime','verify',$PayloadDir)).Stdout|ConvertFrom-Json
  Assert-True ($verifiedPayload.sourceCommit -ceq $ExpectedCommit -and $verifiedPayload.version -ceq $ExpectedVersion -and $verifiedPayload.platform -ceq $ExpectedPlatform) 'Acceptance changed the packaged runtime payload'
  $result.runtimePayloadUnchanged=$true
  Write-SmokePhase 'installer-remove-begin'
  $entry='HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\BezVPN'
  $listed=Get-ItemProperty -LiteralPath $entry
  $removal=Split-InstallerWindowsCommandLine $listed.UninstallString
  Assert-True ($listed.DisplayName -ceq 'BezVPN' -and $removal[-1] -ceq 'remove' -and [StringComparer]::OrdinalIgnoreCase.Equals($removal[-2],$expectedLauncher)) 'BezVPN is not in the list of installed programs'
  [void](Invoke-Bounded -File $removal[0] -Arguments $removal[1..($removal.Count-1)] -Seconds 60)
  $runtimeStopped=$true
  $gone=@((Join-Path $App 'runtime'),(Join-Path $App 'bin'),(Join-Path $App 'bez.ico'),$shortcut,$entry)
  $deadline=[DateTime]::UtcNow.AddSeconds(30)
  do{$left=@($gone|Where-Object {Test-Path -LiteralPath $_});if($left.Count -eq 0){break};Start-Sleep -Milliseconds 500}while([DateTime]::UtcNow -lt $deadline)
  Assert-True ($left.Count -eq 0) ('The removal left '+($left -join ', '))
  Assert-True (-not (Save-InstallerRegistryValue $startup.path $startup.name).present) 'The removal left the start with Windows'
  Assert-True (-not (([string](Save-InstallerRegistryValue $userPath.path $userPath.name).value -split ';') -contains (Join-Path $App 'bin'))) 'The removal left the folder in Path'
  Assert-True (Test-Path -LiteralPath (Join-Path $App 'native-client.json') -PathType Leaf) 'The removal took the settings away'
  $result.removalPassed=$true
  Write-SmokePhase 'installer-remove-end'
 }catch{$errors.Add($_.Exception.Message)}finally{
  Write-SmokePhase 'installer-cleanup-begin'
  try {
   if(Test-Path -LiteralPath (Join-Path $App 'runtime')){
    [void](Invoke-Bounded -File $bez -Arguments @('auto-update','off') -Seconds 10)
    [void](Invoke-Bounded -File $bez -Arguments @('runtime','stop') -Seconds 20)
    foreach($job in @(Get-ChildItem -LiteralPath (Join-Path $App 'runtime-jobs') -Filter '*.json' -ErrorAction SilentlyContinue)){
     $owned=Get-Content -LiteralPath $job.FullName -Raw|ConvertFrom-Json
     $running=Get-Process -Id $owned.pid -ErrorAction SilentlyContinue
     Assert-True (-not ($running -and $running.Path -and [IO.Path]::GetFullPath($running.Path) -ieq [IO.Path]::GetFullPath($owned.executable))) 'Installer runtime survived stop'
    }
   }
   Write-SmokePhase 'installer-cleanup-processes-begin'
   $liveRuntime=@(Get-CimInstance Win32_Process | Where-Object {$_.ExecutablePath -and [IO.Path]::GetFullPath($_.ExecutablePath).StartsWith(([IO.Path]::GetFullPath($App).TrimEnd('\')+'\'),[StringComparison]::OrdinalIgnoreCase)})
   Write-SmokePhase 'installer-cleanup-processes-end'
   Assert-True ($liveRuntime.Count -eq 0) 'An installed runtime process remains alive'
   $runtimeStopped=$true
  }catch{$errors.Add('Runtime cleanup: '+$_.Exception.Message)}
  try {
   $uiStopped=-not $uiLaunched
   if($uiLaunched -and $uiReceipt -and (Test-Path -LiteralPath $uiReceipt)){
    $cleanup=Get-Content -LiteralPath $uiReceipt -Raw|ConvertFrom-Json
    $uiStopped=$cleanup.ownedInstallerProcessesStopped -eq $true -and $cleanup.ownedBrowserProcessesStopped -eq $true
   }
   $clientsStopped=$runtimeStopped -and $uiStopped
   Assert-True $clientsStopped 'Installer, browser and runtime cleanup were not all independently confirmed; keep disposable runner isolated'
   $result.ownedProcessesStopped=$true
  }catch{$clientsStopped=$false;$errors.Add('Client cleanup proof: '+$_.Exception.Message)}
  try {
   if($clientsStopped){$result.setupFailureDiagnosticCollected=Copy-InstallerFailureDiagnostic $App $Directory}
  }catch{$errors.Add('Setup diagnostic could not be collected as a bounded record for this release')}
  try {
   $result.runtimeDiagnosticsCollected=@(Copy-NativeInstallerDiagnostics $App $Directory @($token,$grant,$password))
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
    [Environment]::SetEnvironmentVariable('Path',$(if($userPath.present){[string]$userPath.value}else{$null}),'User')
    Restore-InstallerRegistryValue $userPath
    if($null -ne $shortcutBefore){[IO.File]::WriteAllBytes($shortcut,$shortcutBefore)}elseif(Test-Path -LiteralPath $shortcut){Remove-Item -LiteralPath $shortcut -Force}
    if(-not $programsExisted -and (Test-Path -LiteralPath $programs) -and @(Get-ChildItem -LiteralPath $programs -Force).Count -eq 0){Remove-Item -LiteralPath $programs}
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
  if($activationOwned){try{Remove-Item -LiteralPath $activation -Force -ErrorAction Stop}catch{$errors.Add('Activation cleanup: '+$_.Exception.Message)}}
  foreach($name in $names){[Environment]::SetEnvironmentVariable($name,$environment[$name],'Process')}
  $result.passed=$errors.Count -eq 0;$result.errors=$errors.ToArray()
  Write-Json (Join-Path $Directory 'installer-result.json') $result
 }
 if($errors.Count){throw ($errors -join '; ')}
 return $result
}
