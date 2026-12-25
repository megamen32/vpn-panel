# Dot-sourced by test-windows-native.ps1. This executes the actual installed
# Windows client against a private TLS origin; no public endpoint or account is
# needed. Invoke-Bounded/Write-Json/Assert-True belong to that smoke harness.
function Invoke-NativeTransportAcceptance([string]$Bez,[string]$App,[string]$Directory) {
 $Utf8=[Text.UTF8Encoding]::new($false)
 [void][IO.Directory]::CreateDirectory($Directory)
 $result=[ordered]@{
  schema='bez.windows.transport.v1';localHttpsPassed=$false;httpConnectPassed=$false
  systemProxyReadbackPassed=$false;systemProxyConsumerPassed=$false;deadExitRestoredNetwork=$false
  proxyRestored=$false;engineStopped=$false;settingsRestored=$false;passed=$false
 }
 $saved=@{}
 foreach($name in @('config.json','config-base.json','ports','proxy-mode','connection-requested')){
  $path=Join-Path $App $name
  $saved[$name]=if(Test-Path -LiteralPath $path){[IO.File]::ReadAllBytes($path)}else{$null}
 }
 $initial=Get-NetworkFingerprint
 $server=$null;$serverOut=$null;$serverError=$null;$engine=$null
 $errors=[Collections.Generic.List[string]]::new()
 $readyPath=Join-Path $Directory 'tls-ready.json'
 $stopPath=Join-Path $Directory 'tls-stop'
 $serverPath=Join-Path $Directory 'tls-origin.ps1'
 $proof='bez-windows-'+[Guid]::NewGuid().ToString('N')
 # A self-signed fixture is trusted only by the explicit curl --cacert file and
 # the exact certificate hash in the system-proxy consumer. No root store edit.
 $source=@'
param([string]$Ready,[string]$Stop,[string]$Proof)
$ErrorActionPreference='Stop'
$Utf8=[Text.UTF8Encoding]::new($false)
$root=Split-Path -Parent $Ready
$rsa=[Security.Cryptography.RSA]::Create(2048)
$request=[Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=bez-transport.invalid',$rsa,[Security.Cryptography.HashAlgorithmName]::SHA256,[Security.Cryptography.RSASignaturePadding]::Pkcs1)
$san=[Security.Cryptography.X509Certificates.SubjectAlternativeNameBuilder]::new()
$san.AddDnsName('bez-transport.invalid')
$request.CertificateExtensions.Add($san.Build())
$request.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($false,$false,0,$true))
$request.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509KeyUsageExtension]::new([Security.Cryptography.X509Certificates.X509KeyUsageFlags]::DigitalSignature,$true))
$cert=$request.CreateSelfSigned([DateTimeOffset]::UtcNow.AddMinutes(-5),[DateTimeOffset]::UtcNow.AddHours(1))
# Windows TLS refuses a key that lives only in memory. A PFX import puts it into
# a key container of this user, which goes away together with the certificate.
$pfx=$cert.Export([Security.Cryptography.X509Certificates.X509ContentType]::Pfx,$Proof)
$cert.Dispose()
$cert=[Security.Cryptography.X509Certificates.X509Certificate2]::new($pfx,$Proof,[Security.Cryptography.X509Certificates.X509KeyStorageFlags]::DefaultKeySet)
$certificate=Join-Path $root 'tls-origin.pem'
[IO.File]::WriteAllText($certificate,$cert.ExportCertificatePem(),$Utf8)
$listener=[Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,0)
$listener.Start()
$readyValue=@{port=$listener.LocalEndpoint.Port;certificate=$certificate;thumbprint=$cert.Thumbprint}
[IO.File]::WriteAllText($Ready,($readyValue|ConvertTo-Json -Compress),$Utf8)
$requests=[Collections.Generic.List[object]]::new()
try {
 $deadline=[DateTime]::UtcNow.AddSeconds(150)
 while(-not (Test-Path -LiteralPath $Stop) -and [DateTime]::UtcNow -lt $deadline){
  if(-not $listener.Pending()){Start-Sleep -Milliseconds 50;continue}
  $client=$listener.AcceptTcpClient();$tls=$null
  try{
   $client.ReceiveTimeout=10000;$client.SendTimeout=10000
   $tls=[Net.Security.SslStream]::new($client.GetStream(),$false)
   $tls.ReadTimeout=10000;$tls.WriteTimeout=10000
   $tls.AuthenticateAsServer($cert,$false,[Security.Authentication.SslProtocols]::Tls12,$false)
   $bytes=[Collections.Generic.List[byte]]::new()
   while($bytes.Count -lt 16384){
    $next=$tls.ReadByte();if($next -lt 0){break};$bytes.Add([byte]$next)
    if($bytes.Count -ge 4 -and [Text.Encoding]::ASCII.GetString($bytes.ToArray()).EndsWith("`r`n`r`n")){break}
   }
   $head=[Text.Encoding]::ASCII.GetString($bytes.ToArray())
   if(-not $head.StartsWith('GET /proof HTTP/1.1')){throw 'Unexpected TLS fixture request'}
   $body=[Text.Encoding]::UTF8.GetBytes($Proof)
   $headers=[Text.Encoding]::ASCII.GetBytes("HTTP/1.1 200 OK`r`nContent-Type: text/plain`r`nContent-Length: $($body.Length)`r`nConnection: close`r`n`r`n")
   $tls.Write($headers,0,$headers.Length);$tls.Write($body,0,$body.Length);$tls.Flush()
   $requests.Add(@{method='GET';path='/proof';tls=$true})
  }catch{
   [IO.File]::AppendAllText((Join-Path $root 'tls-errors.log'),($_.Exception.Message+"`n"),$Utf8)
  }finally{if($tls){$tls.Dispose()};$client.Dispose()}
 }
}finally{
 $listener.Stop();$cert.Dispose();$rsa.Dispose()
 [IO.File]::WriteAllText((Join-Path $root 'tls-requests.json'),($requests.ToArray()|ConvertTo-Json -Depth 5),$Utf8)
}
'@
 try {
  [void](Invoke-Bounded -File $Bez -Arguments @('runtime','stop') -Seconds 20)
  [IO.File]::WriteAllText($serverPath,$source,$Utf8)
  $info=[Diagnostics.ProcessStartInfo]::new()
  $info.FileName=Join-Path $PSHOME 'pwsh.exe'
  $info.UseShellExecute=$false;$info.CreateNoWindow=$true
  $info.RedirectStandardOutput=$true;$info.RedirectStandardError=$true
  foreach($arg in @('-NoLogo','-NoProfile','-NonInteractive','-File',$serverPath,'-Ready',$readyPath,'-Stop',$stopPath,'-Proof',$proof)){[void]$info.ArgumentList.Add($arg)}
  $server=[Diagnostics.Process]::new();$server.StartInfo=$info
  Assert-True ($server.Start()) 'Private HTTPS fixture did not start'
  $serverOut=$server.StandardOutput.ReadToEndAsync();$serverError=$server.StandardError.ReadToEndAsync()
  $deadline=[DateTime]::UtcNow.AddSeconds(15)
  while(-not (Test-Path -LiteralPath $readyPath)){
   if($server.HasExited){
    if(-not $serverError.Wait(5000)){throw 'Private HTTPS fixture exited but stderr did not close within five seconds'}
    throw ('Private HTTPS fixture exited: '+$serverError.Result)
   }
   if([DateTime]::UtcNow -gt $deadline){throw 'Private HTTPS fixture did not become ready'}
   Start-Sleep -Milliseconds 100
  }
  $tls=[IO.File]::ReadAllText($readyPath)|ConvertFrom-Json
  $reservations=@()
  try {
   foreach($unused in 1..2){$listener=[Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,0);$listener.Start();$reservations+=$listener}
   $socks=$reservations[0].LocalEndpoint.Port;$http=$reservations[1].LocalEndpoint.Port
  } finally {foreach($listener in $reservations){$listener.Stop()}}
  $config=[ordered]@{
   log=@{loglevel='info'}
   dns=@{hosts=@{'bez-transport.invalid'='127.0.0.1'};servers=@('localhost')}
   api=@{tag='bez-api';services=@('RoutingService')}
   inbounds=@(
    @{tag='socks';listen='127.0.0.1';port=$socks;protocol='socks';settings=@{auth='noauth'}}
    @{tag='http';listen='127.0.0.1';port=$http;protocol='http';settings=@{}}
    @{tag='bez-api';listen='127.0.0.1';port=28111;protocol='dokodemo-door';settings=@{address='127.0.0.1'}}
   )
   outbounds=@(@{tag='direct';protocol='freedom';settings=@{domainStrategy='UseIPv4'}})
   routing=@{domainStrategy='AsIs';balancers=@();rules=@(@{type='field';inboundTag=@('bez-api');outboundTag='bez-api'})}
  }
  Write-Json (Join-Path $App 'config.json') $config
  Write-Json (Join-Path $App 'config-base.json') $config
  [IO.File]::WriteAllText((Join-Path $App 'ports'),("socks=$socks`nhttp=$http`n"),$Utf8)
  [void](Invoke-Bounded -File $Bez -Arguments @('runtime','start') -Seconds 35)
  [void](Invoke-Bounded -File $Bez -Arguments @('connection','local') -Seconds 25)
  $state=Invoke-RestMethod -Uri 'http://127.0.0.1:28110/api/v1/state' -TimeoutSec 10 -NoProxy
  Assert-True ($state.connection -ceq 'local') 'Real Windows Xray was not reported as the owned local connection'
  $engine=[IO.File]::ReadAllText((Join-Path $App 'native-xray-proxy-state.json'))|ConvertFrom-Json
  $owner=[IO.File]::ReadAllText((Join-Path $App 'runtime-jobs\xray-supervisor.json'))|ConvertFrom-Json
  Assert-True ($engine.pid -eq $owner.pid -and $engine.childPid -gt 0) 'Xray child was not bound to the owned supervisor'
  $curl=Join-Path $env:SystemRoot 'System32\curl.exe'
  $url='https://bez-transport.invalid:'+ $tls.port +'/proof'
  $common=@('--silent','--show-error','--fail','--http1.1','--ssl-no-revoke','--cacert',[string]$tls.certificate,'--connect-timeout','4','--max-time','10')
  $direct=Invoke-Bounded -File $curl -Arguments ($common+@('--noproxy','*',$url)) -Seconds 15 -AllowFailure
  Assert-True ($direct.Code -ne 0) 'Private .invalid hostname unexpectedly bypassed the proxy fixture'
  $response=Invoke-Bounded -File $curl -Arguments ($common+@('--noproxy','','--socks5-hostname',('127.0.0.1:'+$socks),$url)) -Seconds 15
  Assert-True ($response.Stdout -ceq $proof) 'Real HTTPS request through native Windows SOCKS returned the wrong content'
  $result.localHttpsPassed=$true
  $response=Invoke-Bounded -File $curl -Arguments ($common+@('--noproxy','','--proxy',('http://127.0.0.1:'+$http),$url)) -Seconds 15
  Assert-True ($response.Stdout -ceq $proof) 'Real HTTPS CONNECT request through native Windows HTTP returned the wrong content'
  $result.httpConnectPassed=$true
  [void](Invoke-Bounded -File $Bez -Arguments @('connection','http') -Seconds 25)
  $status=Invoke-RestMethod -Uri 'http://127.0.0.1:28110/api/status' -TimeoutSec 10 -NoProxy
  $seen='connection='+$status.connection+' proxyManaged='+$status.proxyManaged+' running='+$status.running+' proxyError='+$(if($status.PSObject.Properties['proxyError']){$status.proxyError}else{'-'})+' journal='+(Test-Path -LiteralPath (Join-Path $App 'windows-proxy.json'))+' set='+(Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings').ProxyEnable
  # This route names the kind of the system proxy, /api/v1/state says 'global'.
  Assert-True ($status.connection -ceq 'http' -and $status.proxyManaged -eq $true) ('WinINet proxy was not owned and verified by the native Windows adapter: '+$seen)
  $journal=[IO.File]::ReadAllText((Join-Path $App 'windows-proxy.json'))|ConvertFrom-Json
  Assert-True ($journal.applied.server -ceq ('http=127.0.0.1:'+$http+';https=127.0.0.1:'+$http)) 'Windows adapter applied an unexpected system proxy'
  $result.systemProxyReadbackPassed=$true
  # A fresh .NET process reads Windows' proxy itself. Its destination is a .invalid
  # name known only by the Xray fixture, so a direct request cannot produce proof.
  $consumer=Join-Path $Directory 'system-consumer.ps1'
  $consumerSource=@'
param([string]$Url,[string]$Thumbprint,[int]$Port)
$ErrorActionPreference='Stop'
Add-Type -IgnoreWarnings -WarningAction SilentlyContinue -TypeDefinition @"
using System;
using System.Net;
using System.Net.Http;
public static class BezSystemProxyConsumer {
 public static string Run(string url, string thumbprint, int port) {
  var destination=new Uri(url);
  var proxy=WebRequest.GetSystemWebProxy();
  var selected=proxy.GetProxy(destination);
  if(selected == destination || selected.Host != "127.0.0.1" || selected.Port != port)
   throw new Exception("System proxy discovery did not select Bez");
  using var handler=new HttpClientHandler { Proxy=proxy, UseProxy=true };
  handler.ServerCertificateCustomValidationCallback=(_, cert, __, ___) => cert != null && cert.Thumbprint.Equals(thumbprint,StringComparison.OrdinalIgnoreCase);
  using var client=new HttpClient(handler) { Timeout=TimeSpan.FromSeconds(10) };
  return client.GetStringAsync(destination).GetAwaiter().GetResult();
 }
}
"@
[Console]::Write([BezSystemProxyConsumer]::Run($Url,$Thumbprint,$Port))
'@
  [IO.File]::WriteAllText($consumer,$consumerSource,$Utf8)
  $response=Invoke-Bounded -File (Join-Path $PSHOME 'pwsh.exe') -Arguments @('-NoLogo','-NoProfile','-NonInteractive','-File',$consumer,'-Url',$url,'-Thumbprint',[string]$tls.thumbprint,'-Port',[string]$http) -Seconds 25
  Assert-True ($response.Stdout -ceq $proof) 'System-proxy consumer did not complete verified HTTPS through the Windows adapter'
  $result.systemProxyConsumerPassed=$true
  $result.enginePid=$engine.childPid
  # Every VPN server is dead while the ordinary internet works. The client must
  # give the network back by itself and name the reason in one sentence.
  $verified=Invoke-RestMethod -Uri 'http://127.0.0.1:28110/api/v1/state' -TimeoutSec 10 -NoProxy
  Assert-True ($verified.connectionCheck.status -ceq 'confirmed' -and $null -eq $verified.connectionCheck.problem) 'A working system proxy was not confirmed'
  [void](Invoke-Bounded -File $Bez -Arguments @('connection','off') -Seconds 25)
  $lane=[Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,0);$lane.Start();$lanePort=$lane.LocalEndpoint.Port;$lane.Stop()
  $dead=[ordered]@{};foreach($key in $config.Keys){$dead[$key]=$config[$key]}
  $dead.inbounds=@($config.inbounds)+@(@{tag='bez-canary-node-dead-server';listen='127.0.0.1';port=$lanePort;protocol='socks';settings=@{auth='noauth'}})
  $dead.outbounds=@($config.outbounds)+@(@{tag='dead-server';protocol='vless';settings=@{vnext=@(@{address='127.0.0.1';port=9;users=@(@{id='00000000-0000-4000-8000-000000000001';encryption='none'})})}})
  $dead.routing=[ordered]@{domainStrategy='AsIs';balancers=@();rules=@($config.routing.rules)+@(@{type='field';inboundTag=@('bez-canary-node-dead-server');outboundTag='dead-server'})}
  Write-Json (Join-Path $App 'config.json') $dead
  Write-Json (Join-Path $App 'config-base.json') $dead
  $refused=Invoke-Bounded -File $Bez -Arguments @('connection','http') -Seconds 90 -AllowFailure
  Assert-True ($refused.Code -ne 0) 'A connection without a single working server was reported as connected'
  $after=Invoke-RestMethod -Uri 'http://127.0.0.1:28110/api/v1/state' -TimeoutSec 10 -NoProxy
  Assert-True ($after.connectionCheck.problem -ceq 'no-exit' -and $after.connectionCheck.lastIncident.mode -ceq 'global') ('The dead server was not named: '+($after.connectionCheck|ConvertTo-Json -Compress))
  Assert-True (-not [string]::IsNullOrWhiteSpace($after.connectionCheck.message) -and $after.statusLabel -clike ('*'+$after.connectionCheck.message)) 'The tray and page do not show the reason'
  Assert-True ($after.connection -ceq 'local' -and -not (Test-Path -LiteralPath (Join-Path $App 'windows-proxy.json'))) 'The system proxy still points at a dead connection'
  $result.deadExitRestoredNetwork=$true
 }catch{
  $errors.Add($_.Exception.Message)
  # The run's artifacts are not always reachable, so the reason goes to its log.
  # Everything here belongs to this fixture: no account, server or person.
  foreach($path in @((Join-Path $Directory 'tls-errors.log'),(Join-Path $App 'native-xray-proxy-state.json'),(Join-Path $App 'config.json'))+@(Get-ChildItem -Path (Join-Path $App 'runtime-jobs\*.log')|ForEach-Object {$_.FullName})){
   try{Write-Host ('== '+[IO.Path]::GetFileName($path));Get-Content -LiteralPath $path -Tail 40|Write-Host}catch{Write-Host 'absent'}
  }
 }finally{
  try {
   [void](Invoke-Bounded -File $Bez -Arguments @('connection','off') -Seconds 25)
   [void](Invoke-Bounded -File $Bez -Arguments @('runtime','stop') -Seconds 20)
   Assert-True (-not (Test-Path -LiteralPath (Join-Path $App 'windows-proxy.json'))) 'Windows proxy ownership journal survived disconnect'
   Assert-True (-not (Test-Path -LiteralPath (Join-Path $App 'runtime-jobs\xray-supervisor.json'))) 'Owned Xray supervisor survived disconnect'
   Assert-True (-not (Test-Path -LiteralPath (Join-Path $App 'native-xray-proxy-state.json'))) 'Owned Xray state survived disconnect'
   if($engine){
    $deadline=[DateTime]::UtcNow.AddSeconds(5)
    do{$child=Get-Process -Id $engine.childPid -ErrorAction SilentlyContinue;if(-not $child){break};Start-Sleep -Milliseconds 100}while([DateTime]::UtcNow -lt $deadline)
    Assert-True ($null -eq $child) 'The real Xray child survived supervisor shutdown'
   }
   $result.engineStopped=$true
   $after=Get-NetworkFingerprint
   Assert-True ($initial.sha256 -ceq $after.sha256) 'System proxy/DNS/routes/startup were not restored after real transport acceptance'
   $result.proxyRestored=$true
  }catch{$errors.Add('Transport cleanup: '+$_.Exception.Message)}
  if($server){
   try {
    [IO.File]::WriteAllText($stopPath,'stop',$Utf8)
    if(-not $server.WaitForExit(15000)){$server.Kill($true);[void]$server.WaitForExit(5000)}
    if($serverOut.Wait(5000)){[IO.File]::WriteAllText((Join-Path $Directory 'tls-stdout.log'),$serverOut.Result,$Utf8)}
    if($serverError.Wait(5000)){[IO.File]::WriteAllText((Join-Path $Directory 'tls-stderr.log'),$serverError.Result,$Utf8)}
   }catch{$errors.Add('TLS fixture cleanup: '+$_.Exception.Message)}finally{$server.Dispose()}
  }
  try {
   foreach($name in $saved.Keys){
    $path=Join-Path $App $name
    if($null -eq $saved[$name]){if(Test-Path -LiteralPath $path){Remove-Item -LiteralPath $path -Force}}
    else{[IO.File]::WriteAllBytes($path,$saved[$name])}
   }
   $result.settingsRestored=$true
  }catch{$errors.Add('Fixture restoration: '+$_.Exception.Message)}
  $result.errors=$errors.ToArray();$result.passed=$errors.Count -eq 0
  Write-Json (Join-Path $Directory 'transport-result.json') $result
 }
 if($errors.Count){throw ($errors -join '; ')}
 return $result
}
