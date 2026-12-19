param([Parameter(Mandatory=$true)][string]$HelperPath)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
. $HelperPath
$base='2424a1a6ae9db9f224585d360d3518e3dc3bb0d4'
$tool='rustc exact 1;cargo exact 1;ImageVersion exact 1'
$x=New-FreshBaselineCacheIdentity $base 'windows-x64' 'x86_64-pc-windows-msvc' $tool 'megamen32/vpn-panel'
$a=New-FreshBaselineCacheIdentity $base 'windows-arm64' 'aarch64-pc-windows-msvc' $tool 'megamen32/vpn-panel'
$other=New-FreshBaselineCacheIdentity $base 'windows-x64' 'x86_64-pc-windows-msvc' ($tool+' changed') 'megamen32/vpn-panel'
if($x.Key -eq $a.Key -or $x.Key -eq $other.Key -or -not $x.Key.Contains($base)){throw 'Build key does not encode exact immutable inputs'}
$dir=Join-Path ([IO.Path]::GetTempPath()) ('bez-cache-contract-'+[Guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($dir)
try {
 $files=[ordered]@{}
 foreach($bin in @('bez','bez-tray','bez-native-xray','bez-native-dns')){
  $bytes=[byte[]]::new(72);$bytes[0]=77;$bytes[1]=90;$bytes[60]=64;$bytes[64]=80;$bytes[65]=69
  $bytes[68]=100;$bytes[69]=134
  $path=Join-Path $dir ($bin+'.exe')
  [IO.File]::WriteAllBytes($path,$bytes)
  $files[$bin]=@{sha256=(Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant();bytes=$bytes.Length}
 }
 @{schema='bez.runtime.v1';sourceCommit=$base;version='0.0.1';platform='windows-x64';artifacts=$files} |
   ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $dir 'runtime-manifest.json') -Encoding utf8NoBOM
 if(Test-FreshBaselineCache $dir $x){throw 'Cache without trusted provenance was admitted'}
 Write-FreshBaselineProvenance $dir $x
 if(-not (Test-FreshBaselineCache $dir $x)){throw 'Exact baseline artifact was refused'}
 if(Test-FreshBaselineCache $dir $a){throw 'Different architecture was admitted'}
 if(Test-FreshBaselineCache $dir $other){throw 'Different toolchain was admitted'}
 $path=Join-Path $dir 'bez.exe'
 $bytes=[IO.File]::ReadAllBytes($path);$bytes[68]=100;$bytes[69]=170
 [IO.File]::WriteAllBytes($path,$bytes)
 if(Test-FreshBaselineCache $dir $x){throw 'Modified artifact was admitted'}
 $files['bez'].sha256=(Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
 @{schema='bez.runtime.v1';sourceCommit=$base;version='0.0.1';platform='windows-x64';artifacts=$files} |
   ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $dir 'runtime-manifest.json') -Encoding utf8NoBOM
 Write-FreshBaselineProvenance $dir $x
 if(Test-FreshBaselineCache $dir $x){throw 'Hash-valid artifact for a different processor was admitted'}
} finally {Remove-Item -LiteralPath $dir -Recurse -Force}
