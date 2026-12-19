# The exact trusted Actions cache is only a build optimization. These checks
# also run before a cached executable is invoked or an entry is published.
function New-FreshBaselineCacheIdentity([string]$Sha,[string]$Platform,[string]$Target,[string]$Toolchain,[string]$Repository) {
 if($Sha -cnotmatch '^[0-9a-f]{40}$' -or $Repository -cne 'megamen32/vpn-panel' -or -not $Toolchain){throw 'Fresh cache identity is incomplete'}
 $targets=@{'windows-x64'='x86_64-pc-windows-msvc';'windows-arm64'='aarch64-pc-windows-msvc'}
 if(-not $targets.ContainsKey($Platform) -or $targets[$Platform] -cne $Target){throw 'Fresh cache target/platform mismatch'}
 $identity=[ordered]@{
  schema='bez.windows.fresh-baseline-cache.v1';repository=$Repository
  workflow='.github/workflows/bez-native-windows.yml@refs/heads/acceptance/windows-fresh-updater'
  baseline=$Sha;platform=$Platform;target=$Target
  build='locked-debug-fresh-updater-disposable-test-0.0.1';toolchain=$Toolchain
 }
 $digest=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData(
  [Text.Encoding]::UTF8.GetBytes(($identity|ConvertTo-Json -Compress))
 )).ToLowerInvariant()
 [pscustomobject]@{Key="bez-fresh-A-v1-$Sha-$Platform-$digest";Fields=$identity}
}

function Get-HostedFreshBaselineCacheIdentity {
 if($env:GITHUB_WORKFLOW_REF -cne 'megamen32/vpn-panel/.github/workflows/bez-native-windows.yml@refs/heads/acceptance/windows-fresh-updater' -or
    $env:RUNNER_ENVIRONMENT -cne 'github-hosted' -or $env:GITHUB_EVENT_NAME -cne 'workflow_dispatch' -or -not $env:ImageVersion){
  throw 'Fresh baseline cache must be scoped to the hosted public workflow and its toolchain image'
 }
 $rust=(rustc -Vv)|Out-String
 if($LASTEXITCODE -ne 0){throw 'Cannot determine exact rustc'}
 $cargo=(cargo -V)|Out-String
 if($LASTEXITCODE -ne 0){throw 'Cannot determine exact Cargo'}
 $build=(Get-FileHash -LiteralPath '.github/workflows/bez-native-windows.yml' -Algorithm SHA256).Hash
 $validator=(Get-FileHash -LiteralPath 'scripts/fixtures/windows-fresh-baseline-cache.ps1' -Algorithm SHA256).Hash
 $tool=@($rust.Trim(),$cargo.Trim(),$env:ImageVersion,$env:RUSTUP_TOOLCHAIN,$build,$validator,
  $env:RUSTFLAGS,$env:CARGO_ENCODED_RUSTFLAGS,$env:RUSTC_WRAPPER,$env:CARGO_PROFILE_DEV_DEBUG) -join '|'
 New-FreshBaselineCacheIdentity $env:BEZ_FRESH_BASELINE_SHA $env:BEZ_PLATFORM $env:BEZ_RUST_TARGET $tool $env:GITHUB_REPOSITORY
}

function Read-BoundedFreshCacheJson([string]$Path) {
 $props=Get-Item -LiteralPath $Path -ErrorAction Stop
 if($props.PSIsContainer -or ($props.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $props.Length -gt 16384){throw 'Nonregular or oversized cache metadata'}
 [IO.File]::ReadAllText($props.FullName)|ConvertFrom-Json -AsHashtable
}

function Get-FreshCacheMachine([IO.FileInfo]$File) {
 $stream=[IO.File]::OpenRead($File.FullName)
 try{
  $bytes=[IO.BinaryReader]::new($stream)
  if($stream.Length -lt 70 -or $bytes.ReadUInt16() -ne 0x5a4d){throw 'Missing Windows executable header'}
  $stream.Position=60
  $offset=$bytes.ReadUInt32()
  if($offset -lt 64 -or $offset -gt 65536 -or $offset+6 -gt $stream.Length){throw 'Invalid Windows executable header offset'}
  $stream.Position=$offset
  if($bytes.ReadUInt32() -ne 0x4550){throw 'Missing PE signature'}
  $bytes.ReadUInt16()
 }finally{$stream.Dispose()}
}

function Write-FreshBaselineProvenance([string]$Directory,$Expected) {
 $manifest=Join-Path $Directory 'runtime-manifest.json'
 $receipt=[ordered]@{key=$Expected.Key;identity=$Expected.Fields
  manifestSha256=(Get-FileHash -LiteralPath $manifest -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()}
 $receipt|ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $Directory 'baseline-provenance.json') -Encoding utf8NoBOM
}

function Test-FreshBaselineCache([string]$Directory,$Expected) {
 try{
  $root=Get-Item -LiteralPath $Directory -ErrorAction Stop
  if(-not $root.PSIsContainer -or ($root.Attributes -band [IO.FileAttributes]::ReparsePoint)){return $false}
  $components=@('bez','bez-tray','bez-native-xray','bez-native-dns')
  $allowed=@('runtime-manifest.json','baseline-provenance.json')+@($components|ForEach-Object {$_.ToString()+'.exe'})
  if(Compare-Object @($allowed|Sort-Object) @(Get-ChildItem -LiteralPath $Directory -Force -ErrorAction Stop|ForEach-Object {$_.Name}|Sort-Object) -CaseSensitive){return $false}
  $receipt=Read-BoundedFreshCacheJson (Join-Path $Directory 'baseline-provenance.json')
  if($receipt.key -cne $Expected.Key -or $receipt.identity.Count -ne $Expected.Fields.Count){return $false}
  foreach($field in $Expected.Fields.Keys){if($receipt.identity[$field] -cne $Expected.Fields[$field]){return $false}}
  $path=Join-Path $Directory 'runtime-manifest.json'
  $manifest=Read-BoundedFreshCacheJson $path
  if($receipt.manifestSha256 -cne (Get-FileHash -LiteralPath $path -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant() -or
     $manifest.schema -cne 'bez.runtime.v1' -or $manifest.sourceCommit -cne $Expected.Fields.baseline -or
     $manifest.version -cne '0.0.1' -or $manifest.platform -cne $Expected.Fields.platform -or
     $manifest.artifacts.Count -ne $components.Count){return $false}
  $machine=if($Expected.Fields.platform -ceq 'windows-x64'){0x8664}else{0xaa64}
  foreach($bin in $components){
   $record=$manifest.artifacts[$bin]
   $file=Get-Item -LiteralPath (Join-Path $Directory ($bin+'.exe')) -ErrorAction Stop
   if($file.PSIsContainer -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
      $file.Length -le 0 -or $file.Length -gt 128MB -or $record.bytes -ne $file.Length -or
      $record.sha256 -cnotmatch '^[0-9a-f]{64}$' -or $record.sha256 -cne (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant() -or
      (Get-FreshCacheMachine $file) -ne $machine){return $false}
  }
  return $true
 }catch{return $false}
}
