# The full VPN on a real Windows: one confirmation, then every program goes
# through the server, names included, and whatever dies gives the network back.
# Needs an administrator and a machine that nobody works on.
param(
 [Parameter(Mandatory)][string]$Programs, # bezvpn.exe, bezvpn-engine.exe, bezvpn-dns.exe, bez-release-sign.exe
 [Parameter(Mandatory)][string]$Engine,   # xray.exe, geoip.dat, geosite.dat, sing-box.exe
 [Parameter(Mandatory)][string]$Key       # signs versions that these programs trust
)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$Utf8=[Text.UTF8Encoding]::new($false)
$Work=Join-Path ([IO.Path]::GetTempPath()) ('bezvpn-'+[Guid]::NewGuid().ToString('N'))
$App=Join-Path $Work 'BezVPN'
$Bez=Join-Path ([IO.Path]::GetFullPath($Programs)) 'bezvpn.exe'
$Curl=Join-Path $env:SystemRoot 'System32\curl.exe'
$Installed=Join-Path $env:ProgramFiles 'BezVPN'
$Service='BezVPNTunnel'
$Updater='BezVPNUpdate'
$Rule='BezVPN test server'
$env:BEZ_DESKTOP_STATE_DIR=$App
$env:BEZ_HOME=$App
$env:BEZ_RUNTIME_ROOT=Join-Path $App 'runtime'
$env:BEZ_XRAY_CONFIG=Join-Path $App 'config.json'

function Say([string]$Text){Write-Host "`n== $Text"}
function Client([string[]]$Words,[switch]$MayFail){
 $output=& $Bez @Words 2>&1|Out-String
 $code=$LASTEXITCODE
 Write-Host ('bez '+($Words -join ' ')+' -> '+$code+' '+$output.Trim())
 if($code -ne 0 -and -not $MayFail){throw ('bez '+($Words -join ' ')+' failed: '+$output.Trim())}
 return $code
}
# 403 comes only from the VPN server: the real internet has no such name.
function Page([string]$Url){
 $code=& $Curl -q --noproxy '*' --silent --max-time 5 --output NUL --write-out '%{http_code}' $Url
 return [string]$code
}
function Blocked-Opens{(Page 'http://blocked.example/') -ceq '403'}
function Internet-Opens{@('https://www.gstatic.com/generate_204','https://cp.cloudflare.com/generate_204').Where({(Page $_) -ceq '204'},'First').Count -eq 1}
# Whether the resolver itself was reached: the tunnel answers by itself, with addresses
# of 198.18.0.0/15. The name is a real one, an unknown name would look like silence.
function Heard-By([string]$Resolver){
 $answer=@(Resolve-DnsName -Name 'example.com' -Type A -Server $Resolver -DnsOnly -QuickTimeout -ErrorAction SilentlyContinue|Where-Object {$_.Type -eq 'A'}|ForEach-Object {$_.IPAddress})
 Write-Host ($Resolver+' -> '+($answer -join ','))
 return @($answer|Where-Object {$_ -notmatch '^198\.1[89]\.'}).Count -gt 0
}
function Within([int]$Seconds,[scriptblock]$Test,[string]$Otherwise){
 $end=[DateTime]::UtcNow.AddSeconds($Seconds)
 while(-not (& $Test)){
  if([DateTime]::UtcNow -ge $end){throw $Otherwise}
  Start-Sleep -Milliseconds 300
 }
}
# The Xray of the service: the client's engine and the server are others.
function Carrier{Get-Process -Name 'xray' -ErrorAction SilentlyContinue|Where-Object {$_.Path -ceq (Join-Path $Installed 'xray.exe')}}
# A program asks for a name from the port that has just talked to somebody else.
function Asks-After-A-Call([string]$Resolver){
 $question=[byte[]](0x12,0x34,1,0,0,1,0,0,0,0,0,0,7)+[Text.Encoding]::ASCII.GetBytes('example')+[byte[]](3)+[Text.Encoding]::ASCII.GetBytes('com')+[byte[]](0,0,1,0,1)
 $socket=[Net.Sockets.UdpClient]::new(0,[Net.Sockets.AddressFamily]::InterNetwork)
 try{
  $socket.Client.ReceiveTimeout=2000
  [void]$socket.Send([byte[]](1,2,3),3,'203.0.113.7',40000)
  Start-Sleep -Milliseconds 200
  [void]$socket.Send($question,$question.Length,$Resolver,53)
  $from=[Net.IPEndPoint]::new([Net.IPAddress]::Any,0)
  return $socket.Receive([ref]$from).Length -gt $question.Length
 }catch [Net.Sockets.SocketException]{return $false}finally{$socket.Dispose()}
}
function Card{Get-NetAdapter -Name 'bezvpn0' -ErrorAction SilentlyContinue}
function Network{
 $routes=Get-NetRoute -PolicyStore ActiveStore|Where-Object {$_.DestinationPrefix -in @('0.0.0.0/0','::/0')}|ForEach-Object {$_.InterfaceAlias+' '+$_.NextHop+' '+$_.RouteMetric}|Sort-Object
 $names=Get-DnsClientServerAddress|Where-Object {$_.ServerAddresses}|ForEach-Object {$_.InterfaceAlias+' '+($_.ServerAddresses -join ',')}|Sort-Object
 return (@($routes)+@($names)) -join "`n"
}
function Write-Settings($Path,$Value){[IO.File]::WriteAllText($Path,($Value|ConvertTo-Json -Depth 12),$Utf8)}

$server=$null
$before=Network
try{
 Say 'A computer without the VPN'
 [void][IO.Directory]::CreateDirectory((Join-Path $App 'bin'))
 foreach($name in @('xray.exe','geoip.dat','geosite.dat','sing-box.exe')){Copy-Item -LiteralPath (Join-Path $Engine $name) -Destination (Join-Path $App 'bin')}
 $path=Get-NetRoute -DestinationPrefix '0.0.0.0/0'|Sort-Object {$_.RouteMetric+$_.InterfaceMetric}|Select-Object -First 1
 $address=(Get-NetIPAddress -InterfaceIndex $path.InterfaceIndex -AddressFamily IPv4|Select-Object -First 1).IPAddress
 $id=[Guid]::NewGuid().ToString()
 if(Blocked-Opens){throw 'the blocked site opens without the VPN'}
 if(-not (Internet-Opens)){throw 'this machine has no internet'}
 if(-not (Heard-By '8.8.8.8')){throw 'a leak of names would not be seen on this machine'}

 Say 'A VPN server on the address of this computer'
 $serverSettings=Join-Path $Work 'server.json'
 Write-Settings $serverSettings ([ordered]@{
  # Its own questions about names must not come back through the tunnel.
  dns=@{servers=@('https://8.8.8.8/dns-query')}
  log=@{loglevel='warning';access=(Join-Path $Work 'server-access.log')}
  inbounds=@(@{listen=$address;port=24430;protocol='vless';settings=@{clients=@(@{id=$id});decryption='none'}})
  outbounds=@(@{protocol='freedom';tag='internet';settings=@{domainStrategy='UseIPv4'};streamSettings=@{sockopt=@{interface=$path.InterfaceAlias}}},@{protocol='blackhole';tag='answer';settings=@{response=@{type='http'}}})
  routing=@{rules=@(@{type='field';domain=@('full:blocked.example');outboundTag='answer'})}
 })
 [void](New-NetFirewallRule -DisplayName $Rule -Direction Inbound -Action Allow -Program (Join-Path $App 'bin\xray.exe'))
 # The server is a program of its own, tied to the network card: what it sends must not
 # come back through the tunnel.
 $ServerProgram=Join-Path $Work 'server\xray.exe'
 [void][IO.Directory]::CreateDirectory((Split-Path $ServerProgram))
 Copy-Item -LiteralPath (Join-Path $App 'bin\xray.exe') -Destination $ServerProgram
 [void](New-NetFirewallRule -DisplayName $Rule -Direction Inbound -Action Allow -Program $ServerProgram)
 $server=Start-Process -FilePath $ServerProgram -ArgumentList @('run','-config',('"'+$serverSettings+'"')) -PassThru -WindowStyle Hidden -RedirectStandardOutput (Join-Path $Work 'server.log') -RedirectStandardError (Join-Path $Work 'server-error.log')
 $settings=[ordered]@{
  log=@{loglevel='info'}
  api=@{tag='bez-api';services=@('RoutingService')}
  inbounds=@(
   @{tag='socks';listen='127.0.0.1';port=10808;protocol='socks';settings=@{auth='noauth';udp=$true}}
   @{tag='http';listen='127.0.0.1';port=10809;protocol='http';settings=@{}}
   @{tag='bez-api';listen='127.0.0.1';port=28111;protocol='dokodemo-door';settings=@{address='127.0.0.1'}}
  )
  outbounds=@(
   @{tag='server';protocol='vless';settings=@{vnext=@(@{address=$address;port=24430;users=@(@{id=$id;encryption='none'})})}}
   @{tag='direct';protocol='freedom';settings=@{domainStrategy='UseIPv4'}}
  )
  routing=@{domainStrategy='AsIs';balancers=@();rules=@(@{type='field';inboundTag=@('bez-api');outboundTag='bez-api'})}
 }
 foreach($name in @('config.json','config-base.json')){Write-Settings (Join-Path $App $name) $settings}
 foreach($pair in @{'state'="mode=all`n";'endpoint'="auto-balanced`n";'proxy-mode'="mode=http`n";'ports'="socks=10808`nhttp=10809`n"}.GetEnumerator()){[IO.File]::WriteAllText((Join-Path $App $pair.Key),$pair.Value,$Utf8)}

 Say 'The administrator allows it once'
 if((Client @('connection','vpn') -MayFail) -eq 0){throw 'the full VPN came up without the administrator'}
 [void](Client @('vpn','setup'))
 if(-not (& sc.exe sdshow $Service|Out-String).Contains('LCRPWPLORC')){throw 'the user may not start and stop the service'}
 if((Get-Service -Name $Service).Status -cne 'Stopped'){throw 'the service works before anybody asked for the VPN'}

 Say 'The full VPN'
 [void](Client @('connection','vpn'))
 if(-not (Blocked-Opens)){throw 'the blocked site does not open'}
 if(-not (Internet-Opens)){throw 'the internet does not open through the VPN'}
 if(-not (Select-String -LiteralPath (Join-Path $Work 'server-access.log') -Pattern 'gstatic|cloudflare' -Quiet)){throw 'an ordinary site went past the server'}

 Say 'Names and connections come from different addresses'
 $asked=(Get-DnsClientServerAddress -InterfaceAlias 'bezvpn0' -AddressFamily IPv4).ServerAddresses[0]
 foreach($to in @($asked,'203.0.113.7')){Write-Host ($to+' <- '+(Find-NetRoute -RemoteIPAddress $to|Select-Object -First 1).IPAddress)}
 foreach($try in 1..5){if(-not (Asks-After-A-Call $asked)){throw 'a question from the port of an ended call gets no answer'}}

 Say 'No name leaves the computer'
 foreach($resolver in @('8.8.8.8')+@(Get-DnsClientServerAddress -InterfaceIndex $path.InterfaceIndex -AddressFamily IPv4|ForEach-Object {$_.ServerAddresses})){
  if(Heard-By $resolver){throw ('the resolver '+$resolver+' heard the name of a site')}
 }

 Say 'Xray is killed, then the whole service'
 if(-not (Carrier)){throw 'Xray does not carry the tunnel'}
 Carrier|Stop-Process -Force
 Within 40 {Blocked-Opens} 'the tunnel did not return after Xray was killed'
 Get-Process -Name 'tunnel'|Stop-Process -Force
 Within 40 {Blocked-Opens} 'the tunnel did not return after the service was killed'

 Say 'The engine dies for good'
 Get-Process -Name 'bezvpn-engine'|Stop-Process -Force
 Within 60 {(-not (Card)) -and (Internet-Opens)} 'the ordinary internet did not return'
 if(Blocked-Opens){throw 'the VPN still answers without its engine'}
 [void](Client @('connection','vpn'))
 Within 10 {Blocked-Opens} 'the full VPN did not come back'

 Say 'Smart DNS: only the sites that need it'
 $settings.routing.rules+=@{type='field';domain=@('domain:blocked.example');outboundTag='server'}
 foreach($name in @('config.json','config-base.json')){Write-Settings (Join-Path $App $name) $settings}
 $log=Join-Path $Work 'server-access.log'
 [void](Client @('connection','smart-dns'))
 Within 10 {Blocked-Opens} 'a site that needs the VPN does not open with Smart DNS'
 Start-Sleep -Seconds 1
 $lines=@(Get-Content -LiteralPath $log).Count
 if((Page 'http://www.msftconnecttest.com/connecttest.txt') -cne '200'){throw 'an ordinary site does not open with Smart DNS'}
 if(@(Get-Content -LiteralPath $log|Select-Object -Skip $lines|Select-String 'msftconnecttest').Count){throw 'an ordinary site goes through the VPN with Smart DNS'}
 [void](Client @('connection','vpn'))
 Within 10 {Blocked-Opens} 'the full VPN did not come back after Smart DNS'
 if((Page 'http://www.msftconnecttest.com/connecttest.txt') -cne '200'){throw 'an ordinary site does not open after Smart DNS'}
 if(-not (Select-String -LiteralPath $log -Pattern 'msftconnecttest' -Quiet)){throw 'the full VPN stays as narrow as Smart DNS'}

 Say 'The kill switch'
 [void](Client @('vpn','kill-switch','on'))
 Within 20 {(Blocked-Opens) -and (Internet-Opens)} 'the VPN does not work with the kill switch'
 # The machine stands without internet for a moment, so each look is short.
 Get-Process -Name 'bezvpn-engine'|Stop-Process -Force
 Start-Sleep -Seconds 2
 if(Internet-Opens){throw 'the internet opened without the engine'}
 @(Get-Process -Name 'tunnel' -ErrorAction SilentlyContinue)+@(Carrier)|Stop-Process -Force
 foreach($look in 1..4){if(Internet-Opens){throw 'the internet opened while the service starts again'}}
 if(Heard-By '8.8.8.8'){throw 'a name left the computer past the kill switch'}
 [void](Client @('connection','vpn'))
 Within 20 {(Blocked-Opens) -and (Internet-Opens)} 'the VPN did not return under the kill switch'
 & sc.exe stop $Service|Out-Null
 Within 20 {(Get-Service -Name $Service).Status -ceq 'Stopped'} 'the service does not stop'
 if(Internet-Opens){throw 'the internet opened with the service stopped'}
 [void](Client @('off'))
 Within 15 {Internet-Opens} 'off did not open the internet'
 [void](Client @('vpn','kill-switch','off'))
 [void](Client @('connection','vpn'))
 Within 10 {Blocked-Opens} 'the full VPN did not come back without the kill switch'

 Say 'What 1.5 has left goes on until Xray comes'
 [void](Client @('off'))
 Within 15 {(Get-Service -Name $Service).Status -ceq 'Stopped'} 'the service does not stop'
 Copy-Item -LiteralPath (Join-Path $Engine 'sing-box.exe') -Destination $Installed
 Remove-Item -LiteralPath (Join-Path $Installed 'xray.exe')
 [void](Client @('connection','vpn'))
 Within 10 {(Blocked-Opens) -and (Internet-Opens)} 'the full VPN does not work with the program of 1.5'
 if(Carrier){throw 'this is not the program of 1.5'}

 Say 'The service takes a signed version by itself'
 $sign=Join-Path ([IO.Path]::GetFullPath($Programs)) 'bez-release-sign.exe'
 $platform=if([Runtime.InteropServices.RuntimeInformation]::OSArchitecture -eq 'Arm64'){'windows-arm64'}else{'windows-x64'}
 $files=Join-Path $Work 'version'
 [void][IO.Directory]::CreateDirectory($files)
 foreach($name in @('xray.exe','geoip.dat','geosite.dat','sing-box.exe')){Copy-Item -LiteralPath (Join-Path $Engine $name) -Destination $files}
 foreach($name in @('bezvpn.exe','bezvpn-engine.exe','bezvpn-dns.exe')){Copy-Item -LiteralPath (Join-Path $Programs $name) -Destination $files}
 Copy-Item -LiteralPath (Join-Path $Programs 'bezvpn.exe') -Destination (Join-Path $files 'bezvpn-tray.exe')
 # The same program with another sum: a byte after its end does nothing.
 function Add-Byte([string]$Path){$stream=[IO.File]::Open($Path,[IO.FileMode]::Append);try{$stream.WriteByte(10)}finally{$stream.Dispose()}}
 function Sum([string]$Path){return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash}
 Add-Byte (Join-Path $files 'bezvpn-engine.exe')
 # Returns why the version was refused, nothing after a good update.
 function Offer([string]$Version,[switch]$Damaged){
  $pack=Join-Path $Work ('pack-'+[Guid]::NewGuid().ToString('N'))
  & $sign pack-for-test $Key $Version ('a'*40) $platform $files $pack|Out-Null
  if($LASTEXITCODE -ne 0){throw 'the version is not signed'}
  $folder=Join-Path $Installed 'wish\update'
  if(Test-Path -LiteralPath $folder){Remove-Item -LiteralPath $folder -Recurse -Force}
  [void][IO.Directory]::CreateDirectory($folder)
  foreach($name in @('release.json','release.sig')){Copy-Item -LiteralPath (Join-Path $pack ($platform+'\'+$name)) -Destination $folder}
  foreach($name in @('bezvpn-engine.exe','xray.exe')){Copy-Item -LiteralPath (Join-Path $files $name) -Destination $folder}
  if($Damaged){Add-Byte (Join-Path $folder 'bezvpn-engine.exe')}
  & sc.exe start $Updater|Out-Null
  if($LASTEXITCODE -ne 0){throw 'the updater does not start'}
  Within 120 {(Get-Service -Name $Updater).Status -ceq 'Stopped'} 'the updater does not end'
  $reason=[string](Get-Content -LiteralPath (Join-Path $Installed 'state\update-error.txt') -Raw -Encoding utf8)
  Write-Host ($Version+' -> '+$reason)
  return $reason
 }
 $tunnel=Join-Path $Installed 'tunnel.exe'
 $old=Sum $tunnel
 if(-not (Offer '0.0.1')){throw 'an older version is taken'}
 if(-not (Offer '99.0.0' -Damaged)){throw 'a program that is not the signed one is taken'}
 if((Sum $tunnel) -cne $old){throw 'a refused version replaced something'}
 if(-not (Blocked-Opens)){throw 'a refused version broke the VPN'}
 $reason=Offer '99.0.0'
 if($reason){throw ('the signed version is not taken: '+$reason)}
 if((Sum $tunnel) -cne (Sum (Join-Path $files 'bezvpn-engine.exe'))){throw 'the program is not the new one'}
 Within 10 {(Blocked-Opens) -and (Internet-Opens)} 'the VPN is lost after the update'
 if(-not (Carrier) -or (Test-Path -LiteralPath (Join-Path $Installed 'sing-box.exe'))){throw 'Xray has not taken the place of sing-box'}

 Say 'Off leaves nothing behind'
 [void](Client @('off'))
 Within 15 {(-not (Card)) -and (Internet-Opens)} 'the ordinary internet did not return after off'
 if(Blocked-Opens){throw 'the VPN still works after off'}
 Within 15 {(Get-Service -Name $Service).Status -ceq 'Stopped'} 'the service still works after off'
 Within 15 {(Network) -ceq $before} ("the network settings changed`nbefore:`n"+$before+"`nafter:`n"+(Network))

 Say 'Remove'
 & (Join-Path ([IO.Path]::GetFullPath($Programs)) 'bezvpn-engine.exe') tunnel uninstall
 if($LASTEXITCODE -ne 0){throw 'the removal failed'}
 if(Get-Service -Name $Service,$Updater -ErrorAction SilentlyContinue){throw 'a service is left'}
 if(Test-Path -LiteralPath $Installed){throw 'the folder is left'}
 if(-not (Internet-Opens)){throw 'the internet is closed after the removal'}
 Say 'Everything passed'
}catch{
 Write-Host ('FAILED: '+$_.Exception.Message+"`n"+$_.ScriptStackTrace)
 # Everything printed here belongs to this test: no account, server or person.
 $ErrorActionPreference='Continue'
 foreach($file in @((Join-Path $Installed 'state\status.json'),(Join-Path $Installed 'state\install-error.txt'),(Join-Path $Installed 'state\update-error.txt'),(Join-Path $Installed 'state\carrier.log'),(Join-Path $Installed 'wish\tunnel.json'),(Join-Path $Work 'server.log'),(Join-Path $Work 'server-access.log'),(Join-Path $App 'connection-check.json'),(Join-Path $App 'full-tunnel.json'))+@(Get-ChildItem -Path (Join-Path $App 'runtime-jobs\*.log')|ForEach-Object {$_.FullName})){
  Write-Host ('--- '+$file)
  if(Test-Path -LiteralPath $file){Get-Content -LiteralPath $file -Tail 40|Out-Host}else{Write-Host 'absent'}
 }
 & sc.exe query $Service|Out-Host
 & sc.exe qc $Service|Out-Host
 Get-WinEvent -FilterHashtable @{LogName='System';ProviderName='Service Control Manager'} -MaxEvents 15 -ErrorAction SilentlyContinue|Where-Object {$_.Message -match 'BezVPN'}|ForEach-Object {$_.Message}|Out-Host
 Get-NetAdapter|Format-Table Name,InterfaceDescription,Status|Out-Host
 Network|Out-Host
 & $Curl -q --noproxy '*' --verbose --max-time 5 --output NUL 'http://blocked.example/' 2>&1|Out-Host
 throw
}finally{
 $ErrorActionPreference='Continue'
 & $Bez off 2>&1|Out-Null
 & $Bez runtime stop 2>&1|Out-Null
 if($server -and -not $server.HasExited){Stop-Process -Id $server.Id -Force}
 Get-NetFirewallRule -DisplayName $Rule -ErrorAction SilentlyContinue|Remove-NetFirewallRule
 & (Join-Path ([IO.Path]::GetFullPath($Programs)) 'bezvpn-engine.exe') tunnel uninstall 2>&1|Out-Null
 foreach($name in @($Service,$Updater)){if(Get-Service -Name $name -ErrorAction SilentlyContinue){& sc.exe stop $name|Out-Null;& sc.exe delete $name|Out-Null}}
}
