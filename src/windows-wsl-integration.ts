/** WSL uses the owned Windows proxy; setup never stops a distribution or creates a second tunnel. */
export function windowsWslIntegrationPowerShell(): string {
  return String.raw`

function Get-BezWslPlatform {
  $build=0;$version=$null
  try { $build=[int](Get-CimInstance Win32_OperatingSystem -ErrorAction Stop).BuildNumber } catch {}
  $reported=Invoke-BezWslCommand @('--version') -ListOutput
  if ($reported.ok -and $reported.text -match '(\d+\.\d+\.\d+)') { $version=$Matches[1] }
  $supported=$build -ge 22621 -and $version -and [version]$version -ge [version]'2.0.9'
  return @{supported=[bool]$supported;build=$build;version=$version}
}
function Get-BezWslBytesHash([byte[]]$Bytes) {
  $sha=[Security.Cryptography.SHA256]::Create()
  try { return ([BitConverter]::ToString($sha.ComputeHash($Bytes))).Replace('-','').ToLowerInvariant() }
  finally { $sha.Dispose() }
}
function Get-BezWslFileHash([string]$Path) {
  if (-not [IO.File]::Exists($Path)) { return 'absent' }
  return Get-BezWslBytesHash ([IO.File]::ReadAllBytes($Path))
}
function Write-BezWslFile([string]$Path,[byte[]]$Bytes,[string]$ExpectedHash) {
  if ((Get-BezWslFileHash $Path) -cne $ExpectedHash) { throw 'WSL configuration changed concurrently; nothing was overwritten' }
  $temp=$Path+'.bez-'+[Guid]::NewGuid().ToString('N')
  try {
    [IO.File]::WriteAllBytes($temp,$Bytes)
    if ((Get-BezWslFileHash $Path) -cne $ExpectedHash) { throw 'WSL configuration changed concurrently; nothing was overwritten' }
    if ([IO.File]::Exists($Path)) { [IO.File]::Replace($temp,$Path,($temp+'.old')) }
    else { [IO.File]::Move($temp,$Path) }
  } finally { foreach ($owned in @($temp,($temp+'.old'))) { if ([IO.File]::Exists($owned)) { [IO.File]::Delete($owned) } } }
}
function ConvertTo-BezWslConfiguration([string]$Text) {
  if ($Text.Length -gt 1048576) { throw 'WSL configuration is too large' }
  if ([regex]::Matches($Text,'(?im)^\s*\[wsl2\]\s*(?:[#;].*)?$').Count -gt 1) { throw 'WSL configuration has duplicate wsl2 sections' }
  $newline=if ($Text.Contains([string][char]13+[char]10)) { [string][char]13+[char]10 } else { [string][char]10 }
  $rows=New-Object 'System.Collections.Generic.List[string]'
  $section='';$inserted=$false
  foreach ($line in [regex]::Split($Text,'\r?\n')) {
    if ($line -match '^\s*\[([^\]]+)\]\s*(?:[#;].*)?$') {
      $section=$Matches[1].ToLowerInvariant()
      $rows.Add($line)
      if ($section -eq 'wsl2') {
        $rows.Add('networkingMode=mirrored');$rows.Add('autoProxy=true');$rows.Add('dnsTunneling=true');$inserted=$true
      }
      continue
    }
    if ($section -eq 'wsl2' -and $line -match '^\s*(networkingMode|autoProxy|dnsTunneling)\s*=') { continue }
    $rows.Add($line)
  }
  if (-not $inserted) {
    if ($rows.Count -gt 0 -and $rows[$rows.Count-1] -ne '') { $rows.Add('') }
    $rows.Add('[wsl2]');$rows.Add('networkingMode=mirrored');$rows.Add('autoProxy=true');$rows.Add('dnsTunneling=true')
  }
  return [string]::Join($newline,$rows).TrimEnd([char[]]@([char]13,[char]10))+$newline
}
function Get-BezWslIntegrationState {
  $result=@{enabled=$false;status='off';restartRequired=$false;settings=@{networkingMode='default';autoProxy='default';dnsTunneling='default'};hasSnapshot=$false;canRestore=$false}
  if (-not $env:USERPROFILE -or -not (Test-BezWslUserContext)) { $result.status='interactive_user_required';return $result }
  $config=Join-Path $env:USERPROFILE '.wslconfig'
  $journal=Join-Path $AppDir 'wsl-integration.json'
  $settings=Get-BezWslSettings
  $result.settings=$settings
  if ([IO.File]::Exists($journal)) {
    $result.hasSnapshot=$true
    try {
      $saved=[IO.File]::ReadAllText($journal)|ConvertFrom-Json
      if ($saved.schema -cne 'bez.wsl.integration.v1') { throw 'invalid WSL snapshot' }
      $current=Get-BezWslFileHash $config
      if ($current -ceq $saved.afterHash) {
        $result.enabled=$true;$result.status='configured';$result.restartRequired=[bool]$saved.restartRequired;$result.canRestore=$true
      } elseif ($current -ceq $saved.beforeHash) {
        $result.status='pending_apply';$result.canRestore=$true
      } else { $result.status='changed_elsewhere' }
    } catch { $result.status='snapshot_unavailable' }
  } elseif ($settings.networkingMode -eq 'mirrored' -and $settings.autoProxy -ne 'false' -and $settings.dnsTunneling -ne 'false') { $result.status='configured_elsewhere' }
  return $result
}

# Only explicit setup/status calls may inspect a running distribution.
# Regular dashboard state reads remain filesystem-only and never start WSL.
function Get-BezWslRuntimeObservation([string]$Distribution='') {
  $result=@{observed=$false;distribution=$null;bootId=$null;mode=$null}
  $list=Invoke-BezWslCommand @('--list','--running','--quiet') -ListOutput
  if (-not $list.ok) { return $result }
  $running=@(($list.text -split '\r?\n') | ForEach-Object {$_.Trim()} | Where-Object {$_ -match '^[A-Za-z0-9._ -]{1,128}$'})
  if (-not $Distribution) { $Distribution=$running | Select-Object -First 1 }
  if (-not $Distribution -or $running -cnotcontains $Distribution) { return $result }
  $prefix=@('--distribution',$Distribution,'--exec')
  $boot=Invoke-BezWslCommand ($prefix+@('cat','/proc/sys/kernel/random/boot_id'))
  if (-not $boot.ok -or $boot.text.Trim() -notmatch '^[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}$') { return $result }
  $mode=Invoke-BezWslCommand ($prefix+@('wslinfo','--networking-mode'))
  if (-not $mode.ok) { return $result }
  $result.observed=$true;$result.distribution=$Distribution;$result.bootId=$boot.text.Trim().ToLowerInvariant();$result.mode=$mode.text.Trim()
  return $result
}
function Save-BezWslRestartCheckpoint([string]$Journal) {
  # Capture after the config write: a later boot identity must come from a VM
  # started after that write. A failed observation keeps the warning.
  try {
    $hash=Get-BezWslFileHash $Journal
    $saved=[IO.File]::ReadAllText($Journal)|ConvertFrom-Json
    if (-not $saved.restartRequired) { return }
    $observed=Get-BezWslRuntimeObservation
    if ($observed.observed) {
      $saved|Add-Member -NotePropertyName appliedBootId -NotePropertyValue $observed.bootId -Force
      Write-BezWslFile $Journal ((New-Object Text.UTF8Encoding($false)).GetBytes(($saved|ConvertTo-Json -Compress))) $hash
    }
  } catch {}
}
function Confirm-BezWslRestart([string]$Distribution='') {
  $journal=Join-Path $AppDir 'wsl-integration.json'
  if (-not [IO.File]::Exists($journal)) { return }
  try {
    $hash=Get-BezWslFileHash $journal
    $saved=[IO.File]::ReadAllText($journal)|ConvertFrom-Json
    if ($saved.schema -cne 'bez.wsl.integration.v1' -or -not $saved.restartRequired -or -not $saved.appliedBootId) { return }
    if ((Get-BezWslFileHash (Join-Path $env:USERPROFILE '.wslconfig')) -cne $saved.afterHash) { return }
    $observed=Get-BezWslRuntimeObservation $Distribution
    if ($observed.observed -and $observed.mode -ceq 'mirrored' -and $observed.bootId -cne $saved.appliedBootId) {
      $saved.restartRequired=$false
      $saved|Add-Member -NotePropertyName observedAt -NotePropertyValue ([DateTime]::UtcNow.ToString('o')) -Force
      Write-BezWslFile $journal ((New-Object Text.UTF8Encoding($false)).GetBytes(($saved|ConvertTo-Json -Compress))) $hash
    }
  } catch {}
}

function Set-BezWslIntegration([bool]$Enabled) {
  if (-not (Test-BezWslUserContext)) { throw 'WSL needs the signed-in Windows user session' }
  $config=Join-Path $env:USERPROFILE '.wslconfig'
  $journal=Join-Path $AppDir 'wsl-integration.json'
  if ([IO.File]::Exists($config) -and ((Get-Item -LiteralPath $config -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'WSL configuration is a link; edit it explicitly' }
  if (-not $Enabled) {
    if (-not [IO.File]::Exists($journal)) { return @{ok=$true;changed=$false;enabled=$false;restartRequired=$false} }
    $saved=[IO.File]::ReadAllText($journal)|ConvertFrom-Json
    if ($saved.schema -cne 'bez.wsl.integration.v1') { throw 'invalid WSL snapshot; kept for recovery' }
    $current=Get-BezWslFileHash $config
    if ($current -cne $saved.afterHash -and $current -cne $saved.beforeHash) { throw 'WSL configuration changed outside Bez; saved settings were kept for recovery' }
    $restoreChanged=($current -ceq $saved.afterHash -and $saved.afterHash -cne $saved.beforeHash)
    if ($restoreChanged) {
      if ($saved.existed) { Write-BezWslFile $config ([Convert]::FromBase64String($saved.original)) $saved.afterHash }
      else { [IO.File]::Delete($config) }
    }
    [IO.File]::Delete($journal)
    return @{ok=$true;changed=$restoreChanged;enabled=$false;restartRequired=$restoreChanged}
  }
  $platform=Get-BezWslPlatform
  if (-not $platform.supported) { throw 'WSL proxy inheritance requires Windows 11 22H2 and WSL 2.0.9 or later' }
  if ([IO.File]::Exists($journal)) {
    $state=Get-BezWslIntegrationState
    if ($state.status -eq 'configured') { return @{ok=$true;changed=$false;enabled=$true;restartRequired=$state.restartRequired} }
    if ($state.status -eq 'pending_apply') {
      $saved=[IO.File]::ReadAllText($journal)|ConvertFrom-Json
      $text=if ([IO.File]::Exists($config)) { [IO.File]::ReadAllText($config) } else { '' }
      $bytes=(New-Object Text.UTF8Encoding($false)).GetBytes((ConvertTo-BezWslConfiguration $text))
      if ((Get-BezWslBytesHash $bytes) -cne $saved.afterHash) { throw 'Prepared WSL settings no longer match; restore the snapshot before enabling again' }
      Write-BezWslFile $config $bytes $saved.beforeHash
      Save-BezWslRestartCheckpoint $journal
      return @{ok=$true;changed=$true;enabled=$true;restartRequired=$true}
    }
    throw 'WSL configuration changed outside Bez; saved settings remain available for recovery'
  }
  $existed=[IO.File]::Exists($config)
  $original=if ($existed) { [IO.File]::ReadAllBytes($config) } else { [byte[]]@() }
  $text=if ($existed) { [IO.File]::ReadAllText($config) } else { '' }
  [void](ConvertTo-BezWslConfiguration $text)
  $settings=Get-BezWslSettings
  $already=$settings.networkingMode -eq 'mirrored' -and $settings.autoProxy -ne 'false' -and $settings.dnsTunneling -ne 'false'
  $bytes=if ($already) { $original } else { (New-Object Text.UTF8Encoding($false)).GetBytes((ConvertTo-BezWslConfiguration $text)) }
  $before=if ($existed) { Get-BezWslBytesHash $original } else { 'absent' }
  $after=Get-BezWslBytesHash $bytes
  $snapshot=@{schema='bez.wsl.integration.v1';existed=$existed;original=[Convert]::ToBase64String($original);beforeHash=$before;afterHash=$after;restartRequired=($before -cne $after)}
  [void][IO.Directory]::CreateDirectory($AppDir)
  Write-BezWslFile $journal ((New-Object Text.UTF8Encoding($false)).GetBytes(($snapshot|ConvertTo-Json -Compress))) 'absent'
  try { if ($before -cne $after) { Write-BezWslFile $config $bytes $before } }
  catch { if ((Get-BezWslFileHash $config) -ceq $before) { [IO.File]::Delete($journal) }; throw }
  if ($before -cne $after) { Save-BezWslRestartCheckpoint $journal }
  return @{ok=$true;changed=($before -cne $after);enabled=$true;restartRequired=($before -cne $after)}
}
function Invoke-BezWslProgram([string]$Distribution,[string[]]$ProgramArguments) {
  if (-not (Test-BezWslUserContext)) { throw 'WSL needs the signed-in Windows user session' }
  if (-not $Distribution -or $Distribution -notmatch '^[A-Za-z0-9._ -]{1,128}$' -or $ProgramArguments.Count -eq 0) { throw 'usage: bez wsl run DISTRIBUTION PROGRAM [ARGUMENTS]' }
  $ports=Get-BezProxyPorts -Required
  if (-not (Test-BezProxyReady $ports)) { throw 'Start Bez before running a command through its proxy' }
  $network=Invoke-BezWslCommand @('--distribution',$Distribution,'--exec','wslinfo','--networking-mode')
  if (-not $network.ok -or $network.text.Trim() -cne 'mirrored') { throw 'This WSL instance is not using mirrored networking; apply WSL integration and restart it when your work is saved' }
  $noProxy='localhost,127.0.0.1,::1'
  $environment=@(('HTTP_PROXY='+$ports.HttpUrl),('HTTPS_PROXY='+$ports.HttpUrl),('http_proxy='+$ports.HttpUrl),('https_proxy='+$ports.HttpUrl),('ALL_PROXY='+$ports.SocksUrl),('all_proxy='+$ports.SocksUrl),('NO_PROXY='+$noProxy),('no_proxy='+$noProxy))
  $exe=Get-Command wsl.exe -CommandType Application -ErrorAction Stop
  & $exe.Source @('--distribution',$Distribution,'--exec','env') @environment @ProgramArguments
  $script:BezWslExitCode=$LASTEXITCODE
}
function Invoke-BezWslCli([string[]]$Arguments) {
  $operation=if ($Arguments.Count -gt 0) { $Arguments[0] } else { 'status' }
  switch ($operation) {
    'on' { Set-BezWslIntegration $true | ConvertTo-Json -Depth 8 }
    'off' { Set-BezWslIntegration $false | ConvertTo-Json -Depth 8 }
    'status' { $distro=if($Arguments.Count -gt 1){$Arguments[1]}else{''};Confirm-BezWslRestart $distro;@{integration=(Get-BezWslIntegrationState);diagnostics=(Get-BezWslStatus $distro)}|ConvertTo-Json -Depth 10 }
    'run' { if ($Arguments.Count -lt 3) { throw 'usage: bez wsl run DISTRIBUTION PROGRAM [ARGUMENTS]' };Invoke-BezWslProgram $Arguments[1] $Arguments[2..($Arguments.Count-1)];exit $script:BezWslExitCode }
    default { throw 'usage: bez wsl on|off|status [DISTRIBUTION]|run DISTRIBUTION PROGRAM [ARGUMENTS]' }
  }
}

`;
}
