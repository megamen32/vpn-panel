# An installed Windows client takes a new version by itself, and never a wrong
# one. The programs trust a key made here, so nothing of this is for people.
# Protects: only a signed list and exactly its files are installed, an older
# version is never taken, the page and the tray come back as the new version,
# settings stay, and an update that was cut off is finished or taken back. The
# published 1.4.4, as people have it, becomes this version without them, and so
# does the source of 1.5.2, whose second engine goes from the computer.
param(
 [Parameter(Mandatory)][string]$Engine, # the files of the installer: programs and engine
 [Parameter(Mandatory)][string]$SingBox, # sing-box.exe, which clients of 1.5 ask for
 [Parameter(Mandatory)][string]$Target, # the Rust target of this computer
 [Parameter(Mandatory)][ValidateSet('windows-x64','windows-arm64')][string]$Platform,
 [Parameter(Mandatory)][string]$Version, # of this source, for the report
 [Parameter(Mandatory)][string]$Report  # written only when everything passed
)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
if(-not $IsWindows -or $env:GITHUB_ACTIONS -cne 'true' -or $env:RUNNER_ENVIRONMENT -cne 'github-hosted'){throw 'This check trusts a certificate of its own, so it runs only on a disposable computer'}
$Utf8=[Text.UTF8Encoding]::new($false)
[Console]::OutputEncoding=$Utf8
$Work=Join-Path ([IO.Path]::GetTempPath()) ('bezvpn-update-'+[Guid]::NewGuid().ToString('N'))
$App=Join-Path $Work 'компьютер\BezVPN'
$Cargo=Join-Path $PSScriptRoot '..\rust\bez-autoheal\Cargo.toml'
$TargetDir=if($env:CARGO_TARGET_DIR){$env:CARGO_TARGET_DIR}else{Join-Path (Split-Path -Parent $Cargo) 'target'}
$Built=Join-Path $TargetDir "$Target\release"
$OldCommit='1'*40;$NewCommit='2'*40
[void][IO.Directory]::CreateDirectory($Work)

function Say([string]$Text){Write-Host "`n== $Text"}
function Must([scriptblock]$Command){& $Command;if($LASTEXITCODE -ne 0){throw ("failed: "+$Command)}}
function Sum([string]$Path){(Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()}
function Add-Byte([string]$Path){$stream=[IO.File]::Open($Path,[IO.FileMode]::Append);try{$stream.WriteByte(10)}finally{$stream.Dispose()}}
# The lists of files keep the names that 1.4 asks for; on the disk they are others.
$Programs=[ordered]@{'bez'='bezvpn.exe';'bez-tray'='bezvpn-tray.exe';'bez-native-xray'='bezvpn-engine.exe';'bez-native-dns'='bezvpn-dns.exe'}
function Program([string]$Folder,[string]$Name){
 $path=Join-Path $Folder $Programs[$Name]
 if(Test-Path -LiteralPath $path){return $path}
 return Join-Path $Folder ($Name+'.exe')
}
function Build([string]$Version,[string]$Commit,[string]$Name,[string]$From=$Cargo){
 $folder=Join-Path $Work $Name;[void][IO.Directory]::CreateDirectory($folder)
 $env:BEZ_RELEASE_VERSION=$Version;$env:BEZ_SOURCE_COMMIT=$Commit
 Must {cargo build --locked --release --quiet --target $Target --target-dir $TargetDir --manifest-path $From -p bez-agent|Out-Host}
 $artifacts=[ordered]@{}
 foreach($program in $Programs.Keys){
  $file=Join-Path $folder $Programs[$program]
  Copy-Item -LiteralPath (Join-Path $Built $Programs[$program]) -Destination $file
  $artifacts[$program]=@{sha256=Sum $file;bytes=(Get-Item -LiteralPath $file).Length}
 }
 $manifest=[ordered]@{schema='bez.runtime.v1';sourceCommit=$Commit;version=$Version;platform=$Platform;artifacts=$artifacts}
 [IO.File]::WriteAllText((Join-Path $folder 'runtime-manifest.json'),($manifest|ConvertTo-Json -Depth 5),$Utf8)
 foreach($part in @('xray.exe','geoip.dat','geosite.dat')){Copy-Item -LiteralPath (Join-Path $Engine $part) -Destination $folder}
 Copy-Item -LiteralPath $SingBox -Destination (Join-Path $folder 'sing-box.exe')
 return $folder
}
function Publish([string]$Key,[string]$Version,[string]$Commit){
 $pack=Join-Path $Work ('pack-'+[Guid]::NewGuid().ToString('N'))
 Must {& $sign pack-for-test $Key $Version $Commit $Platform $NewFolder $pack|Out-Null}
 if(Test-Path -LiteralPath $site){Remove-Item -LiteralPath $site -Recurse -Force}
 Move-Item -LiteralPath $pack -Destination $site
}
function Client([string[]]$Words,[switch]$MayFail){
 $output=& $bez @Words 2>&1|Out-String
 $script:Code=$LASTEXITCODE
 Write-Host ('bez '+($Words -join ' ')+' -> '+$script:Code+' '+$output.Trim())
 if($script:Code -ne 0 -and -not $MayFail){throw ('bez '+($Words -join ' ')+' failed')}
 return $output
}
function Page-Is([string]$Commit){
 try{$state=Invoke-RestMethod -Uri 'http://127.0.0.1:28110/api/v1/state' -TimeoutSec 3 -NoProxy}catch{return $false}
 return $state.sourceCommit -ceq $Commit -and $state.connection -ceq 'off'
}
function Tray-Is([string]$Commit){
 # While the service is written anew its file is not there for a moment.
 $written=Join-Path $App 'runtime-jobs\com.bezrabotnyi.bez-tray.json'
 if(-not (Test-Path -LiteralPath $written)){return $false}
 try{$job=Get-Content -LiteralPath $written -Raw|ConvertFrom-Json}catch{return $false}
 if($job.executable -notmatch $Commit -or -not (Get-Process -Id $job.pid -ErrorAction SilentlyContinue)){return $false}
 $seen=& (Program $NewFolder 'bez-tray') --inspect 2>$null|Out-String
 return $LASTEXITCODE -eq 0 -and ($seen|ConvertFrom-Json).nativeIconRegistered -eq $true
}
function Within([int]$Seconds,[scriptblock]$Test,[string]$Otherwise){
 $end=[DateTime]::UtcNow.AddSeconds($Seconds)
 while(-not (& $Test)){if([DateTime]::UtcNow -ge $end){throw $Otherwise};Start-Sleep -Milliseconds 300}
}
function Point-To([string]$Folder){
 $script:App=$Folder;$env:BEZ_DESKTOP_STATE_DIR=$Folder;$env:BEZ_HOME=$Folder
 $env:BEZ_RUNTIME_ROOT=Join-Path $Folder 'runtime';$env:BEZ_XRAY_CONFIG=Join-Path $Folder 'config.json'
}
function Installed{(Client @('runtime','verify')|ConvertFrom-Json).sourceCommit}
function Settings{
 @('state','endpoint','proxy-mode','ports','auto-update','native-client.json','site-routing.json')|ForEach-Object {$_+' '+(Sum (Join-Path $App $_))}|Out-String
}
function Refused([string]$What,[string]$Reason){
 $answer=Client @('upgrade') -MayFail
 if($script:Code -eq 0){throw ('taken: '+$What)}
 if(-not $answer.Contains($Reason)){throw ($What+': the reason is not told')}
 if((Installed) -cne $OldCommit -or (Sum (Join-Path $App 'bin\xray.exe')) -cne $engineBefore -or -not (Page-Is $OldCommit)){throw ($What+': something was replaced')}
}

$server=$null;$certificate=$null;$store=$null
$failed=$null
try{
 Say 'Two versions that trust a key made here'
 Must {cargo build --locked --release --quiet --target $Target --manifest-path $Cargo -p bez-release --bin bez-release-sign|Out-Host}
 $sign=Join-Path $Work 'sign.exe';Copy-Item -LiteralPath (Join-Path $Built 'bez-release-sign.exe') -Destination $sign
 $key=Join-Path $Work 'release.key';$stranger=Join-Path $Work 'stranger.key';$site=Join-Path $Work 'site'
 $env:BEZ_TEST_RELEASE_KEY=(Must {& $sign key $key}|Out-String).Trim()
 Must {& $sign key $stranger|Out-Null}
 $OldFolder=Build '0.9.1' $OldCommit 'old'
 $NewFolder=Build '0.9.2' $NewCommit 'new'
 # The same engine with another sum: a byte after the end of a program does nothing.
 Add-Byte (Join-Path $NewFolder 'xray.exe')

 Say 'A site with versions'
 $secret=[Guid]::NewGuid().ToString('N');$rsa=[Security.Cryptography.RSA]::Create(2048)
 $request=[Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=BezVPN update check',$rsa,[Security.Cryptography.HashAlgorithmName]::SHA256,[Security.Cryptography.RSASignaturePadding]::Pkcs1)
 $names=[Security.Cryptography.X509Certificates.SubjectAlternativeNameBuilder]::new();$names.AddIpAddress([Net.IPAddress]::Loopback)
 $request.CertificateExtensions.Add($names.Build())
 $request.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($true,$false,0,$true))
 $certificate=$request.CreateSelfSigned([DateTimeOffset]::UtcNow.AddMinutes(-5),[DateTimeOffset]::UtcNow.AddHours(1))
 $pfx=Join-Path $Work 'site.pfx'
 [IO.File]::WriteAllBytes($pfx,$certificate.Export([Security.Cryptography.X509Certificates.X509ContentType]::Pfx,$secret))
 $store=[Security.Cryptography.X509Certificates.X509Store]::new('Root','LocalMachine')
 $store.Open([Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite);$store.Add($certificate)
 $ready=Join-Path $Work 'ready';$older=Join-Path $Work 'older'
 $server=Start-Process -FilePath (Get-Command node.exe).Source -ArgumentList @((Join-Path $PSScriptRoot 'fixtures\windows-update-site.mjs'),$pfx,$secret,$site,$ready,$older,'a-key'|ForEach-Object {'"'+$_+'"'}) -WindowStyle Hidden -PassThru
 Within 15 {Test-Path -LiteralPath $ready} 'the site does not start'
 $origin=[IO.File]::ReadAllText($ready)

 Say 'The old version is installed'
 Point-To $App
 $bez=Program $OldFolder 'bez'
 [void](Client @('setup','--no-desktop'))
 foreach($pair in @(@('native-client.json',(@{schema='bez.native.client.v1';baseUrl=$origin;configToken='a-key';version='0.9.1'}|ConvertTo-Json -Compress)),@('endpoint',"auto-maxspeed`n"),@('auto-by-default',"1`n"),@('auto-update',"enabled=0`n"),@('site-routing.json','{"schema":2,"siteOverrides":{},"groupOverrides":{}}'))){
  [IO.File]::WriteAllText((Join-Path $App $pair[0]),$pair[1],$Utf8)
 }
 $settings=Settings;$engineBefore=Sum (Join-Path $App 'bin\xray.exe')
 if(Test-Path -LiteralPath (Join-Path $App 'bin\sing-box.exe')){throw 'a second engine came along'}
 [void](Client @('runtime','start'))
 Within 15 {(Page-Is $OldCommit) -and (Tray-Is $OldCommit)} 'the old version does not start'

 Say 'Wrong versions'
 Refused 'nothing is published' 'не удалось узнать о новой версии'
 Publish $stranger '0.9.2' $NewCommit
 Refused 'a version of a stranger' 'не подписано BezVPN'
 Publish $key '0.9.2' $NewCommit
 $file=Join-Path $site ('files\'+(Sum (Program $NewFolder 'bez')))
 $bytes=[IO.File]::ReadAllBytes($file);$bytes[0]=$bytes[0] -bxor 1;[IO.File]::WriteAllBytes($file,$bytes)
 Refused 'a file that is not the signed one' 'не тот, что подписан'
 Publish $key '0.9.0' ('3'*40)
 [void](Client @('upgrade') -MayFail)
 if((Installed) -cne $OldCommit){throw 'an older version is taken'}

 Say 'The right version, by itself'
 Publish $key '0.9.2' $NewCommit
 [void](Client @('auto-update','now'))
 Within 120 {(Page-Is $NewCommit) -and (Tray-Is $NewCommit)} 'the new version did not come'
 if((Installed) -cne $NewCommit){throw 'the programs are not the new ones'}
 if((Sum (Join-Path $App 'bin\xray.exe')) -cne (Sum (Join-Path $NewFolder 'xray.exe'))){throw 'the engine is not the new one'}
 $after=Settings
 if($after -cne $settings){throw ('the update changed the settings: '+$settings+' -> '+$after)}
 # The page and the tray come back a moment before the update writes its last word.
 Within 60 {-not (Test-Path -LiteralPath (Join-Path $App 'auto-update-request'))} 'the update does not end'
 Say 'The next wish to update is heard'
 [void](Client @('auto-update','now'))
 $watcher=Get-Content -LiteralPath (Join-Path $App 'runtime-jobs\com.bezrabotnyi.bez-auto-update.json') -Raw|ConvertFrom-Json
 if($watcher.executable -notmatch $NewCommit){throw 'the old version still looks for updates'}
 Within 60 {-not (Test-Path -LiteralPath (Join-Path $App 'auto-update-request'))} 'the second look for an update does not end'

 Say 'An update that was cut off'
 $bez=Program $NewFolder 'bez'
 $pointer=Join-Path $App 'runtime\current.json'
 $accepted=Get-Content -LiteralPath $pointer -Raw|ConvertFrom-Json
 $before=$accepted.target -replace $NewCommit,$OldCommit
 if($before -ceq $accepted.target){throw 'the place of a version does not name it'}
 [IO.File]::WriteAllText((Join-Path $App 'runtime\update-journal.json'),(@{phase='activating';next=$before;previous=$accepted.target}|ConvertTo-Json -Compress),$Utf8)
 [IO.File]::WriteAllText($pointer,(@{schema=$accepted.schema;target=$before}|ConvertTo-Json -Compress),$Utf8)
 if((Client @('runtime','recover')|ConvertFrom-Json).recovered -ne $true -or (Installed) -cne $NewCommit){throw 'the accepted version did not return'}
 [void](Client @('runtime','start'))
 Within 15 {(Page-Is $NewCommit) -and (Tray-Is $NewCommit)} 'the page and the tray did not return'
 if((Settings) -cne $settings){throw 'the recovery changed the settings'}
 [void](Client @('runtime','stop'))

 # REMOVE_AFTER(2027-06-30): nobody updates from 1.5 any more.
 Say '1.5.2 becomes this version by itself'
 $source=Join-Path $Work 'source';$repository=Join-Path $PSScriptRoot '..'
 Must {git -C $repository worktree add --quiet --detach $source v1.5.2|Out-Host}
 $OldCommit='5'*40;$OldFolder=Build '0.9.1' $OldCommit 'published' (Join-Path $source 'rust\bez-autoheal\Cargo.toml')
 Must {git -C $repository worktree remove --force $source|Out-Host}
 Point-To (Join-Path $Work 'версия 1.5\BezVPN');$bez=Program $OldFolder 'bez'
 [void](Client @('setup','--no-desktop'))
 foreach($pair in @(@('native-client.json',(@{schema='bez.native.client.v1';baseUrl=$origin;configToken='a-key';version='0.9.1'}|ConvertTo-Json -Compress)),@('auto-update',"enabled=0`n"))){
  [IO.File]::WriteAllText((Join-Path $App $pair[0]),$pair[1],$Utf8)
 }
 $second=Join-Path $App 'bin\sing-box.exe'
 if(-not (Test-Path -LiteralPath $second)){throw 'this is not 1.5'}
 [void](Client @('runtime','start'))
 Within 15 {(Page-Is $OldCommit) -and (Tray-Is $OldCommit)} '1.5.2 does not start'
 [void](Client @('auto-update','now'))
 Within 120 {(Page-Is $NewCommit) -and (Tray-Is $NewCommit)} '1.5.2 did not become this version'
 Within 60 {-not (Test-Path -LiteralPath (Join-Path $App 'auto-update-request'))} 'the update from 1.5.2 does not end'
 $bez=Program $NewFolder 'bez'
 [void](Client @('upgrade'))
 if((Installed) -cne $NewCommit){throw 'the programs of 1.5.2 are still here'}
 if(Test-Path -LiteralPath $second){throw 'the second engine is left'}
 [void](Client @('runtime','stop'))

 Say '1.4.4, as it was published'
 $given=@{'windows-x64'='365ffaabb54ece7018d4dcaaecefcf639b6295aa8f1ac0bd2ad7a8944f1f71e8';'windows-arm64'='9ca45bc21a76352bcba129dd8866d6ee612f5d7744301c7461a06bc30dd2c769'}[$Platform]
 $installer=Join-Path $Work 'earlier.exe';$earlier=Join-Path $Work 'earlier'
 Invoke-WebRequest -Uri ('https://github.com/megamen32/vpn-panel/releases/download/v1.4.4/Bez-1.4.4-'+$Platform+'.exe') -OutFile $installer -MaximumRetryCount 3 -RetryIntervalSec 5
 if((Sum $installer) -cne $given){throw 'this is not the published 1.4.4'}
 Must {7z x -y ('-o'+$earlier) $installer|Out-Null}
 $earlier=Join-Path $earlier '$PLUGINSDIR';$OldFolder=Join-Path $earlier 'native'
 $OldCommit=(Get-Content -LiteralPath (Join-Path $OldFolder 'runtime-manifest.json') -Raw|ConvertFrom-Json).sourceCommit
 # What people see here is only the window; this script of the installer does the work.
 Point-To (Join-Path $Work 'прежний\BezVPN')
 $provision=Join-Path $Work 'provision.json'
 [IO.File]::WriteAllText($provision,(@{schema='bez.native.provision.v1';baseUrl=$origin;configToken='a-key';version='1.4.4'}|ConvertTo-Json -Compress),$Utf8)
 $words=@('-NoLogo','-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',(Join-Path $earlier 'bez-native-install.ps1'),'-PayloadDir',$OldFolder,'-ProvisionPath',$provision,'-ExpectedCommit',$OldCommit,'-ExpectedVersion','1.4.4','-ExpectedPlatform',$Platform,'-AppDir',$App,'-NoDesktop','-SkipConfigurationDownload')
 Must {& (Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe') @words|Out-Host}
 $config='{"inbounds":[],"outbounds":[{"tag":"direct","protocol":"freedom"}],"routing":{"rules":[]}}'
 foreach($pair in @(@('state',"mode=all`n"),@('auto-update',"enabled=1`n"),@('config.json',$config),@('config-base.json',$config),@('site-routing.json','{"schema":2,"siteOverrides":{},"groupOverrides":{}}'))){
  [IO.File]::WriteAllText((Join-Path $App $pair[0]),$pair[1],$Utf8)
 }
 # Nobody has chosen the mode here, so it becomes "Авто"; the rest stays.
 $chosen={(Settings) -replace '(?m)^endpoint .*$',''}
 $settings=& $chosen;$bez=Program $OldFolder 'bez';$NewFolder=$OldFolder
 # That version gives its services the handles of whoever starts them, so they must not be pipes.
 $start=Start-Process -FilePath $bez -ArgumentList 'runtime','start' -RedirectStandardOutput (Join-Path $Work 'start.log') -RedirectStandardError (Join-Path $Work 'start-error.log') -WindowStyle Hidden -PassThru
 Within 60 {$start.HasExited} '1.4.4 does not finish its start'
 Within 30 {(Page-Is $OldCommit) -and (Tray-Is $OldCommit)} '1.4.4 does not start'

 Say 'It becomes this version by itself'
 $manifest=Get-Content -LiteralPath (Join-Path $Engine 'runtime-manifest.json') -Raw|ConvertFrom-Json
 $NewCommit=$manifest.sourceCommit;$NewFolder=$Engine
 $channel=Join-Path $older ($Platform+'\'+$NewCommit);[void][IO.Directory]::CreateDirectory($channel)
 foreach($program in $Programs.Keys){Copy-Item -LiteralPath (Join-Path $Engine $Programs[$program]) -Destination (Join-Path $channel ($program+'.exe'))}
 Copy-Item -LiteralPath (Join-Path $Engine 'runtime-manifest.json') -Destination (Join-Path $older ($Platform+'\manifest.json'))
 # A person does nothing. Its own check comes every quarter of an hour, this mark only hurries it.
 [IO.File]::WriteAllText((Join-Path $App 'auto-update-request'),"requested`n",$Utf8)
 Within 180 {(Page-Is $NewCommit) -and (Tray-Is $NewCommit)} '1.4.4 did not become this version'
 $bez=Program $Engine 'bez'
 if((Installed) -cne $NewCommit){throw 'the programs are not the new ones'}
 $after=& $chosen
 if($after -cne $settings){throw ('the update from 1.4.4 changed the settings: '+$settings+' -> '+$after)}
 # As at the next start of Windows: from here on it has the new names.
 [void](Client @('runtime','start'))
 if([IO.File]::ReadAllText((Join-Path $App 'endpoint')).Trim() -cne 'auto-balanced'){throw 'the mode that nobody has chosen is not the new one'}
 if(-not (Test-Path -LiteralPath (Join-Path $App 'bin\bezvpn.exe')) -or (Test-Path -LiteralPath (Join-Path $App 'bin\bez.ps1'))){throw 'the command of 1.4.4 is still here'}
 [void](Client @('runtime','stop'))
 Say 'Everything passed'
}catch{
 $failed=$_
 Write-Host ('FAILED: '+$_.Exception.Message+"`n"+$_.ScriptStackTrace)
 # Everything printed here belongs to this test: no account, server or person.
 foreach($log in @(Get-ChildItem -Path (Join-Path $App 'runtime-jobs\*.log'),(Join-Path $App 'cli-update-status.json') -ErrorAction SilentlyContinue)){Write-Host ('--- '+$log.Name);Get-Content -LiteralPath $log.FullName -Tail 30|Out-Host}
}finally{
 $ErrorActionPreference='Continue'
 if(Test-Path -LiteralPath (Join-Path $App 'runtime')){& $bez runtime stop 2>&1|Out-Null}
 if($server -and -not $server.HasExited){Stop-Process -Id $server.Id -Force}
 if($store -and $certificate){$store.Remove($certificate);$store.Dispose()}
 foreach($name in @('BEZ_TEST_RELEASE_KEY','BEZ_RELEASE_VERSION','BEZ_SOURCE_COMMIT','BEZ_DESKTOP_STATE_DIR','BEZ_HOME','BEZ_RUNTIME_ROOT','BEZ_XRAY_CONFIG')){[Environment]::SetEnvironmentVariable($name,$null,'Process')}
 Remove-Item -LiteralPath 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\BezVPN' -Recurse -ErrorAction SilentlyContinue
 # A check for a new version that has just begun ends by itself.
 for($try=0;$try -lt 40;$try++){
  $left=@(Get-CimInstance Win32_Process|Where-Object {$_.ExecutablePath -and $_.ExecutablePath.StartsWith($Work,[StringComparison]::OrdinalIgnoreCase)})
  if(-not $left.Count){break}
  Start-Sleep -Milliseconds 500
 }
 if($left.Count -and -not $failed){throw ('programs of the test still run: '+(@($left|ForEach-Object {$_.CommandLine}) -join '; '))}
 Remove-Item -LiteralPath $Work -Recurse -Force -ErrorAction SilentlyContinue
}
if($failed){throw $failed}
[void][IO.Directory]::CreateDirectory((Split-Path -Parent $Report))
[IO.File]::WriteAllText($Report,(@{schema='bez.windows.signed-update.v1';sourceCommit=$env:GITHUB_SHA;version=$Version;platform=$Platform;passed=$true}|ConvertTo-Json),$Utf8)
