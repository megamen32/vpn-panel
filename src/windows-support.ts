import { BEZ_SUPPORT } from "./bez-support-contract.js";

/** Nonblocking local worker. Support credentials and consent live only in memory. */
export function windowsSupportPowerShell(): string {
  return String.raw`
function Initialize-BezSupport {
  if ($script:BezSupportInitialized) { return }
  $script:BezSupportInitialized=$true
  $script:SupportSession=$null; $script:SupportLastAction=$null
  $script:SupportNetwork=$null; $script:SupportRunningAction=$null
  $script:SupportNextPoll=[DateTime]::MinValue; $script:SupportNextStatus=[DateTime]::MinValue
  $script:SupportHttp=$null
  $script:SupportActions=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('__BEZ_SUPPORT_ACTIONS_B64__')) | ConvertFrom-Json
}
function Test-BezTelemetryEnabled {
  try { return (([IO.File]::ReadAllText((Join-Path $AppDir 'telemetry'))).Trim() -ceq 'on') } catch { return $false }
}
function Write-BezSupportSetting([string]$Name,[string]$Value) {
  [void][IO.Directory]::CreateDirectory($AppDir)
  $path=Join-Path $AppDir $Name
  $temporary=Join-Path $AppDir ('.support-' + [Guid]::NewGuid().ToString('N'))
  try {
    [IO.File]::WriteAllText($temporary,$Value,[Text.UTF8Encoding]::new($false))
    if ([IO.File]::Exists($path)) { [IO.File]::Replace($temporary,$path,[NullString]::Value) } else { [IO.File]::Move($temporary,$path) }
  } finally { if ([IO.File]::Exists($temporary)) { [IO.File]::Delete($temporary) } }
}
function Get-BezInstallationId {
  $path=Join-Path $AppDir 'installation.json'
  try {
    $value=[IO.File]::ReadAllText($path) | ConvertFrom-Json
    return ([Guid]::Parse([string]$value)).ToString()
  } catch {
    $value=[Guid]::NewGuid().ToString()
    Write-BezSupportSetting 'installation.json' ($value | ConvertTo-Json -Compress)
    return $value
  }
}
function Test-BezSupportSession($Session) {
  return ($null -ne $Session -and $Session.timer.Elapsed.TotalSeconds -lt 3600 -and [DateTime]::UtcNow -lt $Session.expires)
}
function Get-BezSupportSettings {
  Initialize-BezSupport
  $enabled=Test-BezSupportSession $script:SupportSession
  return @{telemetryEnabled=(Test-BezTelemetryEnabled);supportEnabled=[bool]$enabled;consentUntil=$(if($enabled){$script:SupportSession.until}else{$null});lastAction=$script:SupportLastAction}
}
function Start-BezSupportRequest([string]$Kind,[string]$Path,$Payload,$Session=$null,$Receipt=$null) {
  if (-not $ConfigToken -or ([Uri]$BaseUrl).Scheme -ne 'https') { throw 'Support requires HTTPS' }
  if ($null -eq $script:SupportHttp) {
    Add-Type -AssemblyName System.Net.Http
    $handler=New-Object Net.Http.HttpClientHandler
    $handler.AllowAutoRedirect=$false
    $script:SupportHttp=New-Object Net.Http.HttpClient($handler)
    $script:SupportHttp.Timeout=[TimeSpan]::FromSeconds(6)
    $script:SupportHttp.MaxResponseContentBufferSize=16384
  }
  $request=New-Object Net.Http.HttpRequestMessage([Net.Http.HttpMethod]::Post,($BaseUrl.TrimEnd('/')+$Path))
  $request.Headers.Authorization=New-Object Net.Http.Headers.AuthenticationHeaderValue('Bearer',$ConfigToken)
  $request.Content=New-Object Net.Http.StringContent(($Payload | ConvertTo-Json -Compress -Depth 12),[Text.Encoding]::UTF8,'application/json')
  try { $task=$script:SupportHttp.SendAsync($request) } catch { $request.Dispose(); throw }
  $script:SupportNetwork=@{kind=$Kind;task=$task;request=$request;session=$Session;receipt=$Receipt}
}
function Stop-BezSupportNetwork {
  $pending=$script:SupportNetwork
  $script:SupportNetwork=$null
  if ($script:SupportHttp) { $script:SupportHttp.CancelPendingRequests() }
  if ($pending) { $pending.request.Dispose() }
}
function Set-BezSupportSettings($Payload) {
  Initialize-BezSupport
  if ($Payload -isnot [pscustomobject] -and $Payload -isnot [Collections.IDictionary]) { throw 'Settings object required' }
  $keys=@(if($Payload -is [Collections.IDictionary]){$Payload.Keys}else{$Payload.PSObject.Properties.Name})
  if ($keys.Count -ne 1 -or $keys[0] -notin @('telemetryEnabled','supportEnabled') -or $Payload.($keys[0]) -isnot [bool]) { throw 'Invalid support setting' }
  if ($keys[0] -eq 'telemetryEnabled') {
    Write-BezSupportSetting 'telemetry' $(if($Payload.telemetryEnabled){'on'}else{'off'})
    $script:SupportNextStatus=[DateTime]::MinValue
    if (-not $Payload.telemetryEnabled -and $script:SupportNetwork -and $script:SupportNetwork.kind -eq 'status') { Stop-BezSupportNetwork }
    return
  }
  if ($Payload.supportEnabled) {
    if (-not (Test-BezSupportSession $script:SupportSession)) {
      $bytes=New-Object byte[] 32; $rng=[Security.Cryptography.RandomNumberGenerator]::Create()
      try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
      $expires=[DateTime]::UtcNow.AddHours(1)
      $script:SupportSession=@{key=([BitConverter]::ToString($bytes).Replace('-','').ToLowerInvariant());expires=$expires;until=$expires.ToString('o');timer=[Diagnostics.Stopwatch]::StartNew();seen=(New-Object 'Collections.Generic.HashSet[string]');receipt=$null}
      $script:SupportLastAction=$null
    }
    $script:SupportNextPoll=[DateTime]::MinValue
  } else {
    $old=$script:SupportSession; $script:SupportSession=$null
    Stop-BezSupportNetwork
    if ($old) {
      try { Start-BezSupportRequest 'revoke' '/api/user/bez-support/revoke' @{deviceKey=$old.key;installation=(Get-BezInstallationId)} } catch {}
    }
  }
}
function Get-BezSupportDeviceState {
  $state=Get-BezDesktopState
  $profile=[string]$state.profile
  if ($profile -notin @('smart','all','ru','custom','full','except-ru')) { $profile='unknown' }
  $connection=[string]$state.connection
  if ($connection -notin @('local','http','socks','vpn','smart-dns','off','global')) { $connection='unknown' }
  return @{platform='windows';version=$BezClientVersion;running=[bool]$state.running;profile=$profile;connection=$connection;strategy='unknown'}
}
function Get-BezSupportOffer($Session,$Offer) {
  if ($null -eq $Offer -or $Offer -isnot [pscustomobject]) { return $null }
  $names=@($Offer.PSObject.Properties.Name)
  if ($names.Count -ne 3 -or @($names | Where-Object { $_ -notin @('id','action','expiresAt') }).Count) { return $null }
  try {
    $id=([Guid]::Parse([string]$Offer.id)).ToString()
    $expires=[DateTimeOffset]::ParseExact([string]$Offer.expiresAt,[string[]]@("yyyy-MM-dd'T'HH:mm:ss.FFFFFFFK","yyyy-MM-dd'T'HH:mm:ssK"),[Globalization.CultureInfo]::InvariantCulture,[Globalization.DateTimeStyles]::None)
    $entry=$script:SupportActions.PSObject.Properties[[string]$Offer.action]
  } catch { return $null }
  if (-not $entry -or -not $entry.Value.windows) { return $null }
  if (-not [Object]::ReferenceEquals($script:SupportSession,$Session) -or -not (Test-BezSupportSession $Session) -or $expires.UtcDateTime -le [DateTime]::UtcNow -or $Session.seen.Contains($id) -or $Session.seen.Count -ge 128) { return $null }
  if ($script:SupportRunningAction -or $expires.UtcDateTime -gt [DateTime]::UtcNow.AddSeconds(121)) { return $null }
  [void]$Session.seen.Add($id)
  return @{id=$id;action=[string]$Offer.action;payload=$entry.Value.windows}
}
function Start-BezSupportAction($Session,$Offer) {
  $accepted=Get-BezSupportOffer $Session $Offer
  if (-not $accepted) { return }
  $script:SupportLastAction=@{action=$accepted.action;status='running';at=[DateTime]::UtcNow.ToString('o')}
  try {
    $start=New-Object Diagnostics.ProcessStartInfo
    $start.FileName=Join-Path $PSHOME 'powershell.exe'
    if (-not (Test-Path -LiteralPath $start.FileName)) { $start.FileName=(Get-Process -Id $PID).Path }
    $start.Arguments='-NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "'+$CliPath+'" support-action '+$accepted.action
    $start.UseShellExecute=$false; $start.CreateNoWindow=$true
    $start.RedirectStandardOutput=$true; $start.RedirectStandardError=$true
    $process=New-Object Diagnostics.Process
    $process.StartInfo=$start
    [void]$process.Start()
    $script:SupportRunningAction=@{process=$process;output=$process.StandardOutput.ReadToEndAsync();errors=$process.StandardError.ReadToEndAsync();session=$Session;id=$accepted.id;action=$accepted.action;timer=[Diagnostics.Stopwatch]::StartNew()}
  } catch {
    $Session.receipt=@{id=$accepted.id;result='failed'}
    $script:SupportLastAction=@{action=$accepted.action;status='failed';at=[DateTime]::UtcNow.ToString('o')}
  }
}
function Complete-BezSupportAction {
  $active=$script:SupportRunningAction
  if (-not $active) { return }
  if (-not $active.process.HasExited) {
    if ($active.timer.Elapsed.TotalSeconds -lt 120) { return }
    try { $active.process.Kill() } catch {}
    if (-not $active.process.HasExited) { return }
  }
  $script:SupportRunningAction=$null
  $result='failed'
  try {
    $output=$active.output.GetAwaiter().GetResult()
    if ($active.process.ExitCode -eq 0 -and $output -match '(?m)^BEZ_SUPPORT_RESULT=(applied|accepted|failed|declined)\r?$') { $result=$Matches[1] }
  } catch {} finally { $active.process.Dispose() }
  if ($null -eq $script:SupportSession -or [Object]::ReferenceEquals($script:SupportSession,$active.session)) { $script:SupportLastAction=@{action=$active.action;status=$result;at=[DateTime]::UtcNow.ToString('o')} }
  if ([Object]::ReferenceEquals($script:SupportSession,$active.session)) { $active.session.receipt=@{id=$active.id;result=$result} }
  $script:SupportNextPoll=[DateTime]::MinValue
}
function Invoke-BezSupportActionCommand([string]$Action) {
  Initialize-BezSupport
  $entry=$script:SupportActions.PSObject.Properties[$Action]
  if (-not $entry -or -not $entry.Value.windows) { throw 'Unsupported support action' }
  $payload=$entry.Value.windows
  if ($payload.action -eq 'quick-setup') {
    $response=Invoke-BezQuickSetup
    $result=if($response.outcome -in @('healthy','repaired','switched')){'applied'}else{'failed'}
  } else {
    $response=Invoke-BezDesktopAction $payload
    $result=if($response.ok -eq $false){'failed'}else{'applied'}
  }
  Write-Output ('BEZ_SUPPORT_RESULT='+$result)
}
function Invoke-BezSupportTick {
  Initialize-BezSupport
  Complete-BezSupportAction
  $pending=$script:SupportNetwork
  if ($pending) {
    if (-not $pending.task.IsCompleted) { return }
    $script:SupportNetwork=$null
    try {
      $response=$pending.task.GetAwaiter().GetResult()
      try {
        if ($response.IsSuccessStatusCode) {
          $data=$response.Content.ReadAsStringAsync().GetAwaiter().GetResult() | ConvertFrom-Json
          if ($pending.kind -eq 'poll' -and [Object]::ReferenceEquals($script:SupportSession,$pending.session) -and (Test-BezSupportSession $pending.session)) {
            if ([Object]::ReferenceEquals($pending.session.receipt,$pending.receipt)) { $pending.session.receipt=$null }
            Start-BezSupportAction $pending.session $data.request
          }
        }
      } finally { $response.Dispose() }
    } catch {} finally { $pending.request.Dispose() }
  }
  if (-not $ConfigToken -or $script:SupportRunningAction) { return }
  $now=[DateTime]::UtcNow
  if (Test-BezSupportSession $script:SupportSession) {
    if ($now -ge $script:SupportNextPoll) {
      $script:SupportNextPoll=$now.AddSeconds(15)
      $session=$script:SupportSession
      $body=@{deviceKey=$session.key;installation=(Get-BezInstallationId);consentUntil=$session.until;state=(Get-BezSupportDeviceState)}
      if ($session.receipt) { $body.receipt=$session.receipt }
      try { Start-BezSupportRequest 'poll' '/api/user/bez-support/poll' $body $session $session.receipt } catch {}
      return
    }
  }
  if ((Test-BezTelemetryEnabled) -and $now -ge $script:SupportNextStatus) {
    $script:SupportNextStatus=$now.AddSeconds(120)
    try { Start-BezSupportRequest 'status' '/api/user/bez-device-status' @{installation=(Get-BezInstallationId);state=(Get-BezSupportDeviceState)} } catch {}
  }
}
function Close-BezSupport {
  Stop-BezSupportNetwork
  $script:SupportSession=$null
  if ($script:SupportHttp) { $script:SupportHttp.Dispose(); $script:SupportHttp=$null }
}
`.replace("__BEZ_SUPPORT_ACTIONS_B64__", () => Buffer.from(JSON.stringify(BEZ_SUPPORT), "utf8").toString("base64"));
}
