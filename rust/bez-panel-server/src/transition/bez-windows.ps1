# Bez rootless Windows client
# The way from the script client to BezVPN. That client takes this file for its
# own next version, looks for the names below in it and starts it with
# `install`; the command from the account page starts it too. It installs the
# current version and gives it the account; the settings stay where they are.
# REMOVE_AFTER(2027-12-31): together with the last script client.
$BaseUrl = '__BEZ_SITE__'
$ConfigToken = '__BEZ_PERSONAL_TOKEN__'
$BezClientVersion = '__BEZ_VERSION__'

$BezState = Join-Path $env:LOCALAPPDATA 'BezVPN'
$BezEarlier = Join-Path $BezState 'bin\bez.ps1'
$BezClient = Join-Path $BezState 'bin\bezvpn.exe'

function Get-BezPlatform {
  # A 32-bit console of a 64-bit Windows names the real one apart.
  $kind = if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }
  if ($kind -ceq 'ARM64') { 'windows-arm64' } elseif ($kind -ceq 'AMD64') { 'windows-x64' } else { throw 'BezVPN works on 64-bit Windows only' }
}
function Invoke-BezEarlier([string[]]$Words) {
  $powershell = Join-Path ([Environment]::GetFolderPath('System')) 'WindowsPowerShell\v1.0\powershell.exe'
  & $powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $BezEarlier @Words | Out-Null
  if ($LASTEXITCODE -ne 0) { throw ('the earlier client did not answer to ' + ($Words -join ' ')) }
}
function Test-BezEarlierRunning {
  $engine = Join-Path $BezState 'bin\xray.exe'
  $null -ne (Get-Process -Name xray -ErrorAction SilentlyContinue | Where-Object { $_.Path -ieq $engine } | Select-Object -First 1)
}
# Without the file it is the whole system, as that client takes it.
function Get-BezEarlierConnection {
  $file = Join-Path $BezState 'connection'
  $value = if (Test-Path -LiteralPath $file) { ([IO.File]::ReadAllText($file)).Trim() }
  if ($value -in 'local', 'global', 'smart-dns') { $value } else { 'global' }
}
# Its page holds the port that the new page needs.
function Stop-BezEarlierPage {
  Get-CimInstance -ClassName Win32_Process -Filter "Name = 'powershell.exe'" -ErrorAction SilentlyContinue | Where-Object {
    $_.ProcessId -ne $PID -and $_.CommandLine -and $_.CommandLine.Contains($BezState) -and $_.CommandLine -match '\b(web-serve|tray-serve)\b'
  } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
}
function Save-BezAccount {
  $account = Join-Path $BezState 'native-client.json'
  if ((Test-Path -LiteralPath $account) -and (Get-Item -LiteralPath $account).Length -gt 0) { return }
  [void][IO.Directory]::CreateDirectory($BezState)
  $value = [ordered]@{ schema = 'bez.native.client.v1'; baseUrl = $BaseUrl; configToken = $ConfigToken; version = $BezClientVersion }
  [IO.File]::WriteAllText($account, ($value | ConvertTo-Json -Compress), [Text.UTF8Encoding]::new($false))
}
function Install-Bez {
  $ErrorActionPreference = 'Stop'
  $folder = Join-Path ([IO.Path]::GetTempPath()) ('bezvpn-' + [Guid]::NewGuid().ToString('N'))
  [void][IO.Directory]::CreateDirectory($folder)
  $platform = Get-BezPlatform
  $installer = Join-Path $folder ('BezVPN-' + $BezClientVersion + '-' + $platform + '.exe')
  try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    $ProgressPreference = 'SilentlyContinue'
    Invoke-WebRequest -UseBasicParsing -Uri ($BaseUrl + '/install/bez-package/' + $platform) -OutFile $installer -TimeoutSec 900
    $start = New-Object byte[] 2
    $stream = [IO.File]::OpenRead($installer)
    try { [void]$stream.Read($start, 0, 2) } finally { $stream.Dispose() }
    if ($start[0] -ne 0x4D -or $start[1] -ne 0x5A) { throw 'the site did not give an installer; the earlier version stays' }
    $earlier = Test-Path -LiteralPath $BezEarlier
    $running = $earlier -and (Test-BezEarlierRunning)
    $connection = Get-BezEarlierConnection
    if ($running) { Invoke-BezEarlier 'off' }
    try {
      Stop-BezEarlierPage
      Save-BezAccount
      # `-Wait` would also wait for the client that the installer has started,
      # and that one stays. Without the handle there is no exit code later.
      $done = Start-Process -FilePath $installer -PassThru
      [void]$done.Handle
      $done.WaitForExit()
      if ($done.ExitCode -ne 0 -or -not (Test-Path -LiteralPath $BezClient)) { throw 'BezVPN was not installed; the earlier version stays' }
    } catch {
      if ($running -and (Test-Path -LiteralPath $BezEarlier)) { Invoke-BezEarlier 'connection', $connection }
      throw
    }
    $run = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
    foreach ($name in 'BezVPN-Web', 'BezVPN-Tray') { Remove-ItemProperty -Path $run -Name $name -ErrorAction SilentlyContinue }
    & $BezClient update | Out-Null
    if ($running) {
      & $BezClient connection $connection | Out-Null
      if ($LASTEXITCODE -ne 0) { Write-Host 'BezVPN is off: turn it on on its page, http://127.0.0.1:28110/' }
    }
    Write-Host ('BezVPN ' + $BezClientVersion + ' is installed and updates itself from now on')
  } finally { Remove-Item -LiteralPath $folder -Recurse -Force -ErrorAction SilentlyContinue }
}
# The earlier client accepts its next version only with all of these names.
function Install-Cli { Install-Bez }
function New-BezInstallCheckpoint { }
function Restore-BezInstallCheckpoint { }
function Restart-BezInstallUi { }
function Start-WebServe { }
# After the command from the account page people type `bez install`.
function bez {
  if ($args.Count -eq 0 -or $args[0] -in 'install', 'update', 'upgrade') { if (-not (Test-Path -LiteralPath $BezClient)) { Install-Bez } }
  else { & $BezClient @args }
}
Install-Bez
