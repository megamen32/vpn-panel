# An installed Windows client takes a new version by itself, and never a wrong
# one. The programs trust a key made here, so nothing of this is for people.
# Protects: only a signed list and exactly its files are installed, an older
# version is never taken, the page and the tray come back as the new version,
# settings stay, and an update that was cut off is finished or taken back.
param(
 [Parameter(Mandatory)][string]$Engine, # xray.exe, geoip.dat, geosite.dat, sing-box.exe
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
$Built=Join-Path $(if($env:CARGO_TARGET_DIR){$env:CARGO_TARGET_DIR}else{Join-Path (Split-Path -Parent $Cargo) 'target'}) "$Target\release"
$OldCommit='1'*40;$NewCommit='2'*40
[void][IO.Directory]::CreateDirectory($Work)

function Say([string]$Text){Write-Host "`n== $Text"}
function Must([scriptblock]$Command){& $Command;if($LASTEXITCODE -ne 0){throw ("failed: "+$Command)}}
function Sum([string]$Path){(Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()}
function Add-Byte([string]$Path){$stream=[IO.File]::Open($Path,[IO.FileMode]::Append);try{$stream.WriteByte(10)}finally{$stream.Dispose()}}
function Build([string]$Version,[string]$Commit,[string]$Name){
 $folder=Join-Path $Work $Name;[void][IO.Directory]::CreateDirectory($folder)
 $env:BEZ_RELEASE_VERSION=$Version;$env:BEZ_SOURCE_COMMIT=$Commit
 Must {cargo build --locked --release --quiet --target $Target --manifest-path $Cargo -p bez-agent|Out-Host}
 $artifacts=[ordered]@{}
 foreach($program in @('bez','bez-tray','bez-native-xray','bez-native-dns')){
  $file=Join-Path $folder ($program+'.exe')
  Copy-Item -LiteralPath (Join-Path $Built ($program+'.exe')) -Destination $file
  $artifacts[$program]=@{sha256=Sum $file;bytes=(Get-Item -LiteralPath $file).Length}
 }
 $manifest=[ordered]@{schema='bez.runtime.v1';sourceCommit=$Commit;version=$Version;platform=$Platform;artifacts=$artifacts}
 [IO.File]::WriteAllText((Join-Path $folder 'runtime-manifest.json'),($manifest|ConvertTo-Json -Depth 5),$Utf8)
 foreach($part in @('xray.exe','geoip.dat','geosite.dat','sing-box.exe')){Copy-Item -LiteralPath (Join-Path $Engine $part) -Destination $folder}
 return $folder
}
function Publish([string]$Key,[string]$Version,[string]$Commit){
 $pack=Join-Path $Work ('pack-'+[Guid]::NewGuid().ToString('N'))
 Must {& $sign pack $Key $Version $Commit $Platform $NewFolder $pack|Out-Null}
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
 $job=Get-Content -LiteralPath (Join-Path $App 'runtime-jobs\com.bezrabotnyi.bez-tray.json') -Raw|ConvertFrom-Json
 if($job.executable -notmatch $Commit -or -not (Get-Process -Id $job.pid -ErrorAction SilentlyContinue)){return $false}
 $seen=& (Join-Path $NewFolder 'bez-tray.exe') --inspect 2>$null|Out-String
 return $LASTEXITCODE -eq 0 -and ($seen|ConvertFrom-Json).nativeIconRegistered -eq $true
}
function Within([int]$Seconds,[scriptblock]$Test,[string]$Otherwise){
 $end=[DateTime]::UtcNow.AddSeconds($Seconds)
 while(-not (& $Test)){if([DateTime]::UtcNow -ge $end){throw $Otherwise};Start-Sleep -Milliseconds 300}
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
 $ready=Join-Path $Work 'ready'
 $server=Start-Process -FilePath (Get-Command node.exe).Source -ArgumentList @((Join-Path $PSScriptRoot 'fixtures\windows-update-site.mjs'),$pfx,$secret,$site,$ready|ForEach-Object {'"'+$_+'"'}) -WindowStyle Hidden -PassThru
 Within 15 {Test-Path -LiteralPath $ready} 'the site does not start'
 $origin=[IO.File]::ReadAllText($ready)

 Say 'The old version is installed'
 $env:BEZ_DESKTOP_STATE_DIR=$App;$env:BEZ_HOME=$App
 $env:BEZ_RUNTIME_ROOT=Join-Path $App 'runtime';$env:BEZ_XRAY_CONFIG=Join-Path $App 'config.json'
 $bez=Join-Path $OldFolder 'bez.exe'
 [void](Client @('setup','--no-desktop'))
 foreach($pair in @(@('native-client.json',(@{schema='bez.native.client.v1';baseUrl=$origin;configToken='a-key';version='0.9.1'}|ConvertTo-Json -Compress)),@('endpoint',"auto-maxspeed`n"),@('auto-by-default',"1`n"),@('auto-update',"enabled=0`n"),@('site-routing.json','{"schema":2,"siteOverrides":{},"groupOverrides":{}}'))){
  [IO.File]::WriteAllText((Join-Path $App $pair[0]),$pair[1],$Utf8)
 }
 $settings=Settings;$engineBefore=Sum (Join-Path $App 'bin\xray.exe')
 [void](Client @('runtime','start'))
 Within 15 {(Page-Is $OldCommit) -and (Tray-Is $OldCommit)} 'the old version does not start'

 Say 'Wrong versions'
 Refused 'nothing is published' 'не удалось узнать о новой версии'
 Publish $stranger '0.9.2' $NewCommit
 Refused 'a version of a stranger' 'не подписано BezVPN'
 Publish $key '0.9.2' $NewCommit
 $file=Join-Path $site ('files\'+(Sum (Join-Path $NewFolder 'bez.exe')))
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
 $bez=Join-Path $NewFolder 'bez.exe'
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
 $left=@(Get-CimInstance Win32_Process|Where-Object {$_.ExecutablePath -and $_.ExecutablePath.StartsWith($App,[StringComparison]::OrdinalIgnoreCase)})
 if($left.Count -and -not $failed){throw 'programs of the test still run'}
 Remove-Item -LiteralPath $Work -Recurse -Force -ErrorAction SilentlyContinue
}
if($failed){throw $failed}
[void][IO.Directory]::CreateDirectory((Split-Path -Parent $Report))
[IO.File]::WriteAllText($Report,(@{schema='bez.windows.signed-update.v1';sourceCommit=$env:GITHUB_SHA;version=$Version;platform=$Platform;passed=$true}|ConvertTo-Json),$Utf8)
