/** Read-only diagnostics in the Windows user session; never changes WSL or hosts. */
export function windowsWslDiagnosticsPowerShell(): string {
  return String.raw`
function Get-BezWslSettings {
  $result=[ordered]@{networkingMode='default';autoProxy='default';dnsTunneling='default'}
  $path=Join-Path $env:USERPROFILE '.wslconfig'
  $section=''
  if (Test-Path -LiteralPath $path -PathType Leaf) {
    foreach ($line in (Get-Content -LiteralPath $path -ErrorAction Stop)) {
      if ($line -match '^\s*\[([^\]]+)\]\s*(?:[#;].*)?$') { $section=$Matches[1].ToLowerInvariant(); continue }
      if ($section -ne 'wsl2') { continue }
      if ($line -match '^\s*(networkingMode|autoProxy|dnsTunneling)\s*=\s*([A-Za-z0-9_-]+)\s*(?:[#;].*)?$') {
        $key=$Matches[1];$value=$Matches[2].ToLowerInvariant()
        if ($key -ieq 'networkingMode' -and $value -in @('nat','mirrored','virtioproxy','none','bridged')) { $result.networkingMode=$value }
        elseif ($key -ieq 'autoProxy' -and $value -in @('true','false')) { $result.autoProxy=$value }
        elseif ($key -ieq 'dnsTunneling' -and $value -in @('true','false')) { $result.dnsTunneling=$value }
      }
    }
  }
  return $result
}
function Test-BezWslUserContext {
  try { return (-not [Security.Principal.WindowsIdentity]::GetCurrent().IsSystem) } catch { return $false }
}
function Invoke-BezWslCommand([string[]]$Arguments,[switch]$ListOutput) {
  $process=$null
  try {
    $exe=Get-Command wsl.exe -CommandType Application -ErrorAction Stop
    $start=New-Object Diagnostics.ProcessStartInfo
    $start.FileName=$exe.Source
    $start.UseShellExecute=$false
    $start.CreateNoWindow=$true
    $start.RedirectStandardOutput=$true
    $start.RedirectStandardError=$true
    $start.StandardOutputEncoding=if ($ListOutput) { [Text.Encoding]::Unicode } else { [Text.Encoding]::UTF8 }
    $start.StandardErrorEncoding=[Text.Encoding]::UTF8
    $start.Arguments=(@($Arguments | ForEach-Object {
      if ($_ -match '[\x00-\x1f"\\]') { throw 'unsupported WSL argument' }
      '"'+$_+'"'
    }) -join ' ')
    $process=[Diagnostics.Process]::Start($start)
    $output=$process.StandardOutput.ReadToEndAsync();$errors=$process.StandardError.ReadToEndAsync()
    if (-not $process.WaitForExit(12000)) {
      try { $process.Kill() } catch {}
      return @{ok=$false;code='timeout';exit=$null;text=''}
    }
    if (-not $output.Wait(1000) -or -not $errors.Wait(1000)) {
      return @{ok=$false;code='output_timeout';exit=$process.ExitCode;text=''}
    }
    return @{ok=($process.ExitCode -eq 0);code='completed';exit=$process.ExitCode;text=$output.Result.Replace([string][char]0,'').Trim([char]0xfeff).Trim()}
  } catch { return @{ok=$false;code='wsl_unavailable';exit=$null;text=''} }
  finally { if ($process) { $process.Dispose() } }
}
function Get-BezWslStatus([string]$Distribution) {
  $settings=Get-BezWslSettings
  $result=[ordered]@{schema='bez.wsl.status.v1';settings=$settings;status='unknown';running=@();distribution=$null;probes=@()}
  if (-not (Test-BezWslUserContext)) { $result.status='interactive_user_required'; return $result }
  $list=Invoke-BezWslCommand @('--list','--running','--quiet') -ListOutput
  if (-not $list.ok) { $result.status=$list.code; if ($list.code -eq 'completed') { $result.status='list_failed' }; return $result }
  $result.running=@(($list.text -split '\r?\n') | ForEach-Object {$_.Trim()} | Where-Object {$_ -match '^[A-Za-z0-9._ -]{1,128}$'})
  $result.status='listed'
  if (-not $Distribution) { return $result }
  if ($result.running -cnotcontains $Distribution) { $result.status='distribution_not_running';return $result }
  $result.distribution=$Distribution
  $ports=Get-BezProxyPorts
  $ready=Test-BezProxyReady $ports
  $result.ownedProxyReady=[bool]$ready
  foreach ($hostName in @('chatgpt.com','www.youtube.com')) {
    $prefix=@("--distribution",$Distribution,"--exec")
    $dns=Invoke-BezWslCommand ($prefix+@('getent','ahostsv4',$hostName))
    foreach ($route in @('default','explicit-proxy')) {
      if ($route -eq 'explicit-proxy' -and -not $ready) { $result.probes+=@{host=$hostName;route=$route;state='owned_proxy_unavailable';httpCode=$null;dns=$dns.ok};continue }
      $argsForCurl=@('curl','--silent','--show-error','--connect-timeout','4','--max-time','8','--output','/dev/null','--write-out','%{http_code}')
      if ($route -eq 'explicit-proxy') { $argsForCurl+=@('--proxy',$ports.HttpUrl,'--noproxy','') }
      $response=Invoke-BezWslCommand ($prefix+$argsForCurl+@('https://'+$hostName+'/'))
      $code=$null; if ($response.text -match '^[1-5][0-9]{2}$') { $code=[int]$response.text }
      $result.probes+=@{host=$hostName;route=$route;state=$response.code;curlExit=$response.exit;httpCode=$code;dns=$dns.ok}
    }
  }
  $result.status='probed'
  return $result
}
`;
}
