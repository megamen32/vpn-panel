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
$generated=$request.CreateSelfSigned([DateTimeOffset]::UtcNow.AddMinutes(-5),[DateTimeOffset]::UtcNow.AddHours(1))
# Schannel needs a user key container for an SslStream server credential.
# Import from memory without PersistKeySet or a root-store change; Dispose
# releases the temporary key. Keep Unix on its native in-memory credential.
$keyStorage='InMemory'
$cert=$generated
if($IsWindows){
 $kind=[Security.Cryptography.X509Certificates.X509ContentType]::Pkcs12
 $flags=[Security.Cryptography.X509Certificates.X509KeyStorageFlags]::UserKeySet
 $password=[Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(24))
 $pfx=$generated.Export($kind,$password)
 try {
  $cert=[Security.Cryptography.X509Certificates.X509Certificate2]::new($pfx,$password,$flags)
  $keyStorage='WindowsUserTemporary'
 } finally {
  [Array]::Clear($pfx,0,$pfx.Length)
  $generated.Dispose()
 }
}
$certificate=Join-Path $root 'tls-origin.pem'
[IO.File]::WriteAllText($certificate,$cert.ExportCertificatePem(),$Utf8)
$listener=[Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,0)
$listener.Start()
$readyValue=@{port=$listener.LocalEndpoint.Port;certificate=$certificate;thumbprint=$cert.Thumbprint;keyStorage=$keyStorage}
[IO.File]::WriteAllText(($Ready+".tmp"),($readyValue|ConvertTo-Json -Compress),$Utf8)
[IO.File]::Move(($Ready+".tmp"),$Ready)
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
   [IO.File]::AppendAllText((Join-Path $root 'tls-errors.log'),($_.Exception.ToString()+"`n"),$Utf8)
  }finally{if($tls){$tls.Dispose()};$client.Dispose()}
 }
}finally{
 $listener.Stop();$cert.Dispose();$rsa.Dispose()
 [IO.File]::WriteAllText((Join-Path $root 'tls-requests.json'),($requests.ToArray()|ConvertTo-Json -Depth 5),$Utf8)
}
