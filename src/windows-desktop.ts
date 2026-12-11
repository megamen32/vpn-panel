/** Native Windows adapter. Product vocabulary/menu comes from bez-desktop-contract. */
export function windowsDesktopPowerShell(): string {
  return String.raw`
function Test-BezOwnedXray {
  return (@(Get-BezOwnedXrayProcesses).Count -gt 0)
}
function Get-BezProxyDiagnostics {
  $pac='unknown';$wpad=$null;$conflict=$null
  try {
    $settings=Get-SystemProxySnapshot
    if ($null -eq $settings.Flags) {return @{pac=$pac;wpad=$wpad;conflict=$conflict}}
    $pac='off';$wpad=([int]$settings.Flags -band 8) -ne 0
    if (([int]$settings.Flags -band 4) -ne 0) {
      $ownUrls=@(('http://127.0.0.1:'+$WebPort+'/proxy.pac'),('http://localhost:'+$WebPort+'/proxy.pac'))
      $pac=if($ownUrls -contains [string]$settings.AutoConfigURL){'bez'}else{'external'}
    }
    $desired=Get-BezDesiredConnection
    $conflict=($desired -in @('global','smart-dns')) -and ($pac -ne 'off' -or $wpad -or ($desired -eq 'smart-dns' -and $settings.ProxyEnable -eq 1))
  } catch {}
  return @{pac=$pac;wpad=$wpad;conflict=$conflict}
}
function Test-BezManagedProxy($Ports = $null) {
  if ($null -eq $Ports) { $Ports = Get-BezProxyPorts }
  if (-not $Ports.Valid) { return $false }
  $settings = Get-SystemProxySnapshot
  return ($settings.ProxyEnable -eq 1 -and [String]::Equals([string]$settings.ProxyServer, (Get-BezProxyServer $Ports), [StringComparison]::OrdinalIgnoreCase))
}
function Test-BezOwnedProxyCheckpoint {
  if(-not $ProxyStatePath -or -not (Test-Path -LiteralPath $ProxyStatePath)){return $false}
  try {
    $snapshot=Get-Content -LiteralPath $ProxyStatePath -Raw -Encoding UTF8 | ConvertFrom-Json
    $current=Get-SystemProxySnapshot
    return ($null -ne $snapshot.applied.Flags -and $null -ne $current.Flags -and
      (Test-SystemProxySnapshot $current $snapshot.applied))
  } catch {return $false}
}
function Get-BezDesiredConnection {
  if ($ConnectionPath -and (Test-Path -LiteralPath $ConnectionPath)) {
    $value = (Get-Content -LiteralPath $ConnectionPath -Raw).Trim()
    if ($value -in @('local','global','smart-dns')) { return $value }
  }
  return 'global'
}
function Apply-BezConnection {
  $desired=Get-BezDesiredConnection
  if ($desired -eq 'smart-dns') {
    try {
      $null=Start-BezSmartDns
      Enable-BezDirectSystemProxy
    } catch {
      Stop-BezSmartDns
      Restore-SystemProxy
      throw
    }
  } else {
    Stop-BezSmartDns
    if($desired -eq 'local'){Restore-SystemProxy}else{Enable-SystemProxy}
  }
}
function Set-BezConnection([string]$Value) {
  if ($Value -eq 'off') {Off-Bez;return}
  if ($Value -notin @('local','global','smart-dns')) {throw 'unsupported connection'}
  $previous=Get-BezDesiredConnection
  Set-Content -LiteralPath $ConnectionPath -Value $Value -Encoding ASCII
  try {Activate-Bez (Get-Mode)}
  catch {
    Set-Content -LiteralPath $ConnectionPath -Value $previous -Encoding ASCII
    try {Apply-BezConnection} catch {}
    throw
  }
}
function Set-BezProfile([string]$Mode,[switch]$ConfirmCached,[switch]$Refresh) {
  if ($Mode -eq 'full') { $Mode='all' }
  if ($Mode -cnotin @('smart','all')) { throw 'unsupported profile' }
  if (-not (Test-Installed)) { throw 'run bez install first' }
  $wasRunning=Test-BezOwnedXray
  $wasManaged=Test-BezManagedProxy
  $wasSmartDns=[bool](Get-BezSmartDnsState).running
  $wasProxyOwned=Test-BezOwnedProxyCheckpoint
  $previous=Get-Mode
  if (-not $Refresh -and $previous -ceq $Mode -and $wasRunning) { Write-Host ('bez: profile '+$Mode+' already active'); return }
  $backup=Join-Path $AppDir ('.profile-rollback-'+[Guid]::NewGuid().ToString('N'))
  [void](New-Item -ItemType Directory -Path $backup -ErrorAction Stop)
  $backupConfig=Join-Path $backup 'config.json'; $backupState=Join-Path $backup 'state'
  $hadState=Test-Path -LiteralPath $StatePath
  $keepBackup=$false; $restarted=$false
  try {
    Copy-Item -LiteralPath $ConfigPath -Destination $backupConfig -ErrorAction Stop
    if ($hadState) { Copy-Item -LiteralPath $StatePath -Destination $backupState -ErrorAction Stop }
    try {
      Get-Config $Mode -ExplicitProfile -ConfirmCached:$ConfirmCached
      if ($wasRunning) {
        Stop-BezSmartDns
        $restarted=$true
        Start-Xray
        if (-not (Wait-Proxy)) { throw 'new Xray process is not ready' }
        if ($wasSmartDns) {
          $null=Start-BezSmartDns
          if ($wasProxyOwned) { Enable-BezDirectSystemProxy }
        } elseif ($wasManaged -and $wasProxyOwned) { Enable-SystemProxy }
      }
      Set-Content -LiteralPath $StatePath -Value ('mode='+$Mode) -Encoding ASCII -ErrorAction Stop
      Write-Host ('bez: profile '+$Mode+$(if($wasRunning){' enabled'}else{'; connection remains off'}))
    } catch {
      $applyError=$_
      try {
        $changed=(-not (Test-Path -LiteralPath $ConfigPath)) -or
          ((Get-FileHash -LiteralPath $backupConfig -Algorithm SHA256 -ErrorAction Stop).Hash -cne
           (Get-FileHash -LiteralPath $ConfigPath -Algorithm SHA256 -ErrorAction Stop).Hash)
        if ($changed) { Copy-Item -LiteralPath $backupConfig -Destination $ConfigPath -Force -ErrorAction Stop }
        if ($hadState) { Copy-Item -LiteralPath $backupState -Destination $StatePath -Force -ErrorAction Stop }
        elseif (Test-Path -LiteralPath $StatePath) { Remove-Item -LiteralPath $StatePath -Force -ErrorAction Stop }
        if ($wasRunning -and ($changed -or $restarted)) {
          Stop-BezSmartDns
          Start-Xray
          if (-not (Wait-Proxy)) { throw 'previous Xray process is not ready' }
          if ($wasSmartDns) {
            $null=Start-BezSmartDns
            if ($wasProxyOwned) { Enable-BezDirectSystemProxy }
          } elseif ($wasManaged -and $wasProxyOwned) { Enable-SystemProxy }
        }
      } catch {
        $keepBackup=$true
        try { Stop-BezSmartDns; Stop-Daemon; Stop-XrayProcess; if ($wasProxyOwned) { Restore-SystemProxy } } catch {}
        throw ('profile update failed; rollback failed; previous configuration retained in '+$backup)
      }
      throw $applyError
    }
  } finally {
    if (-not $keepBackup) { Remove-Item -LiteralPath $backup -Recurse -Force -ErrorAction SilentlyContinue }
  }
}
function Get-BezDesktopState {
  $ports = Get-BezProxyPorts
  $running = Test-BezProxyReady $ports
  $managed = Test-BezManagedProxy $ports
  $dns=Get-BezSmartDnsState
  $connection = if ($running) { if ($dns.running) {'smart-dns'} elseif ($managed) { 'global' } else { 'local' } } else { 'off' }
  $mode = Get-BezDesktopProfile (Get-Mode)
  $health = if ($running -and (Get-BezDesiredConnection) -eq 'smart-dns' -and (-not $dns.running -or $dns.state -eq 'warning')) {'degraded'} elseif ($running) { 'ready' } elseif ($managed) { 'degraded' } else { 'off' }
  $targets = @()
  $preview = Get-BezHostsPreview
  foreach ($target in $BezHostsPolicy.targets) {
    $targets += @{id=$target.id;label=$target.label;checked=([bool]($preview.current -match [regex]::Escape($target.ip)))}
  }
  $targets += @{id='off';label=$BezDesktopContract.hostActions.off;checked=(-not $preview.current)}
  $candidates = @()
  $selected = $null
  if (Test-Path $ConfigPath) {
    try {
      $config = Get-Content -LiteralPath $ConfigPath -Raw -Encoding UTF8 | ConvertFrom-Json
      foreach ($outbound in $config.outbounds) {
        if ($outbound.protocol -notin @('freedom','blackhole','dns')) { $candidates += @{id=[string]$outbound.tag;label=[string]$outbound.tag} }
      }
      if ($null -ne $config.routing.balancers -and @($config.routing.balancers).Count -gt 0) { $selected='auto' }
    } catch {}
  }
  $state = [ordered]@{
    schema=$BezDesktopContract.stateSchema; contractVersion=$BezDesktopContract.contractVersion; clientVersion=$BezClientVersion
    running=[bool]$running; connection=$connection; transport=$(if ($managed) { 'http' } else { $null })
    routing=@{mode=$mode;default=(Get-BezDesktopDefaultRoute $mode)}
    statusLabel=$BezDesktopContract.statusLabels.PSObject.Properties[$health].Value
    endpoint=@{selected=$selected;active=$null;strategy=$null;candidates=@($candidates)}
    capabilities=@{profiles=@('smart','full');connections=@('off','local','global','smart-dns');transports=@();actions=@('profile','connection','update','upgrade','check','route-check','hosts-target','wsl-integration','off')}
    update=@{state='idle';current=$BezClientVersion;latest=$null;automatic=$false}
    network=@{label=''};hosts=@{targets=@($targets);groups=@()}
    proxy=@{http=$ports.Http;socks=$ports.Socks};proxyManaged=[bool]$managed
    proxyDiagnostics=(Get-BezProxyDiagnostics)
    wsl=(Get-BezWslIntegrationState)
    support=(Get-BezSupportSettings)
    smartDns=$dns
    csrfToken=$script:WebCsrf
    profile=(Get-Mode)
  }
  $state.menu=@(Get-BezDesktopMenu $state)
  return $state
}
function Invoke-BezRouteCheck([string]$Domain) {
  $ports = Get-BezProxyPorts
  $ownedReady = Test-BezProxyReady $ports
  $results = [ordered]@{}
  foreach ($route in @('direct','proxy')) {
    if ($route -eq 'proxy' -and -not $ownedReady) {
      $results[$route]=@{reachable=$false;httpCode=0;detail='owned_proxy_unavailable'}
      continue
    }
    $response=$null; $code=0; $detail=''
    try {
      $request=[Net.HttpWebRequest]::Create('https://' + $Domain + '/')
      $request.Method='HEAD'; $request.AllowAutoRedirect=$false; $request.Timeout=8000; $request.ReadWriteTimeout=8000
      $request.Proxy=if ($route -eq 'proxy') { New-Object Net.WebProxy($ports.HttpUrl) } else { $null }
      $response=$request.GetResponse(); $code=[int]$response.StatusCode
    } catch {
      if ($_.Exception.Response) { $response=$_.Exception.Response; $code=[int]$response.StatusCode } else { $detail=$_.Exception.Message }
    } finally { if ($null -ne $response) { $response.Close() } }
    $results[$route]=@{reachable=($code -ge 200 -and $code -lt 500 -and $code -ne 408);httpCode=$code;detail=$detail}
  }
  return @{ok=$true;address=$Domain;measurements=$results}
}
function Assert-BezUpgradeCandidate([string]$Path) {
  $parseTokens=$null;$parseErrors=$null
  $ast=[Management.Automation.Language.Parser]::ParseFile($Path,[ref]$parseTokens,[ref]$parseErrors)
  if ($parseErrors.Count) {throw 'downloaded installer is not valid PowerShell'}
  $content=[IO.File]::ReadAllText($Path)
  $functions=@($ast.EndBlock.Statements | Where-Object {$_ -is [Management.Automation.Language.FunctionDefinitionAst]} | ForEach-Object {$_.Name})
  if (-not $content.StartsWith('# Bez rootless Windows client')) {throw 'invalid installer response'}
  foreach($name in @('Install-Bez','Install-Cli','New-BezInstallCheckpoint','Restore-BezInstallCheckpoint','Restart-BezInstallUi','Start-WebServe')) {
    if($functions -cnotcontains $name){throw 'upgrade requires a transactional installer'}
  }
  # An upgrade changes the version, but must keep the authenticated account and server.
  foreach($entry in @(@{name='BaseUrl';value=$BaseUrl},@{name='ConfigToken';value=$ConfigToken})) {
    $literal='$'+$entry.name+" = '"+$entry.value.Replace("'","''")+"'"
    if($content -cnotmatch ('(?m)^'+[regex]::Escape($literal)+'\r?$')){throw ('installer '+$entry.name+' does not match this request')}
  }
  if($content -cnotmatch "(?m)^[$]BezClientVersion = '[0-9]+[.][0-9]+[.][0-9]+(?:-[0-9A-Za-z.-]+)?'\r?$"){throw 'installer has no valid client version'}
}
function Invoke-BezUpgradeInstaller([string]$Path) {
  $powershell=Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::System)) 'WindowsPowerShell\v1.0\powershell.exe'
  # Run the candidate's Install-Bez transaction. It checkpoints the installed CLI,
  # refreshes the chosen profile, preserves off state, and rolls back failed UI startup.
  & $powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $Path install
  if($LASTEXITCODE -ne 0){throw ('client installation failed with exit code '+$LASTEXITCODE)}
}
function Upgrade-Bez {
  $download=Join-Path $BinDir ('.bez-upgrade-'+[Guid]::NewGuid().ToString('N')+'.ps1')
  try {
    Invoke-WebRequest -UseBasicParsing -Uri ($BaseUrl+'/install/bez-windows') -Headers @{Authorization=('Bearer '+$ConfigToken)} -OutFile $download -TimeoutSec 25 -MaximumRedirection 0
    Assert-BezUpgradeCandidate $download
    Invoke-BezUpgradeInstaller $download
    Write-Host 'bez: client updated; profile and connection state were preserved'
  } finally {if(Test-Path -LiteralPath $download){Remove-Item -LiteralPath $download -Force -ErrorAction SilentlyContinue}}
}
function Restart-BezUi {
  Start-Sleep -Milliseconds 1500
  Get-CimInstance -ClassName Win32_Process -Filter "Name = 'powershell.exe'" -ErrorAction SilentlyContinue | Where-Object {
    $_.ProcessId -ne $PID -and $_.CommandLine -and $_.CommandLine.Contains($CliPath) -and $_.CommandLine -match '\b(web-serve|tray-serve)\b'
  } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
  Ensure-Tray
}
function Invoke-BezDesktopAction($Payload) {
  switch ($Payload.action) {
    'profile' {
      $arguments=@('profile',[string]$Payload.value)
      if ($Payload.confirmation -ceq 'profile-cache') { $arguments+='--use-cached' }
      $result=Invoke-BezCli $arguments
      if ($result.code -eq 75 -and @($result.output -split '\r?\n') -ccontains 'BEZ_CONFIRM_PROFILE_CACHE') { return (Get-BezConfirmationResponse 'profile-cache') }
    }
    'connection' { $result=Invoke-BezCli @('connection',[string]$Payload.value) }
    'off' { $result=Invoke-BezCli @('off') }
    'update' { $result=Invoke-BezCli @('update') }
    'upgrade' { $result=Invoke-BezCli @('upgrade') }
    'check' { return (Invoke-TelegramCheck) }
    'route-check' { return (Invoke-BezRouteCheck ([string]$Payload.value)) }
    'wsl-integration' { return (Set-BezWslIntegration ([bool]$Payload.value)) }
    'hosts-target' {
      $detail=Set-BezHosts ([string]$Payload.value) -AcceptUnverified:($Payload.confirmation -ceq 'hosts-unverified')
      if ($detail -is [Collections.IDictionary] -and $detail.code -ceq 'confirmation_required') { return $detail }
      return @{ok=$true;detail=$detail}
    }
    default { throw 'unsupported action' }
  }
  return @{ok=($result.code -eq 0);detail=$result.output}
}
function Start-BezTray {
  $mutex=New-Object Threading.Mutex($false,'Local\BezVPN-Tray-v1')
  $ownsMutex=$false; $icon=$null; $timer=$null; $menu=$null; $http=$null
  try {
    try { $ownsMutex=$mutex.WaitOne(0) } catch [Threading.AbandonedMutexException] { $ownsMutex=$true }
    if (-not $ownsMutex) { return }
    Add-Type -AssemblyName System.Windows.Forms
    Add-Type -AssemblyName System.Drawing
    Add-Type -AssemblyName System.Net.Http
    Ensure-Web
    $handler=New-Object Net.Http.HttpClientHandler
    $handler.UseProxy=$false
    $http=New-Object Net.Http.HttpClient($handler)
    $http.Timeout=[TimeSpan]::FromMinutes(3)
    $script:TrayHttp=$http
    $script:TrayBase='http://127.0.0.1:' + $WebPort
    $script:TrayState=$null; $script:TrayPoll=$null; $script:TrayAction=$null; $script:TrayRetry=$null
    $script:TrayPollStale=$false
    $script:TrayNextPoll=[DateTime]::MinValue
    $icon=New-Object Windows.Forms.NotifyIcon
    $icon.Icon=[Drawing.SystemIcons]::Shield; $icon.Text='Bez'; $icon.Visible=$true
    $script:TrayIcon=$icon
    function Start-BezTrayAction($Payload,[int]$Attempt=0) {
      if ($null -ne $script:TrayAction -or ($Attempt -eq 0 -and $script:TrayRetry)) { return }
      $request=New-Object Net.Http.HttpRequestMessage([Net.Http.HttpMethod]::Post,($script:TrayBase + '/api/v1/actions'))
      $request.Headers.Add('X-Bez-CSRF',[string]$script:TrayState.csrfToken)
      $request.Content=New-Object Net.Http.StringContent(($Payload | ConvertTo-Json -Compress -Depth 20),[Text.Encoding]::UTF8,'application/json')
      $script:TrayAction=@{task=$script:TrayHttp.SendAsync($request);request=$request;payload=$Payload;attempt=$Attempt}
    }
    function Add-BezTrayNodes($Items,$Nodes) {
      foreach ($node in $Nodes) {
        if ($node.kind -eq 'separator') { [void]$Items.Add((New-Object Windows.Forms.ToolStripSeparator)); continue }
        $item=New-Object Windows.Forms.ToolStripMenuItem([string]$node.label)
        $item.Enabled=[bool]$node.enabled; $item.Checked=[bool]$node.checked; $item.Tag=$node
        if ($node.children) { Add-BezTrayNodes $item.DropDownItems $node.children }
        elseif ($node.kind -eq 'action') {
          $item.add_Click({param($sender,$eventArgs)
            $selected=$sender.Tag
            if ($selected.local -eq 'open') { Start-Process ($script:TrayBase + '/') }
            elseif ($selected.local -eq 'quit') { [Windows.Forms.Application]::Exit() }
            elseif ($selected.payload) { Start-BezTrayAction $selected.payload }
          })
        }
        [void]$Items.Add($item)
      }
    }
    function Show-BezTrayConfirmation([string]$Message) {
      $labels=$BezDesktopContract.confirmationUi
      $form=New-Object Windows.Forms.Form
      try {
        $form.Text=$labels.title; $form.StartPosition='CenterScreen'; $form.ClientSize=New-Object Drawing.Size(460,190)
        $form.FormBorderStyle='FixedDialog'; $form.MaximizeBox=$false; $form.MinimizeBox=$false
        $label=New-Object Windows.Forms.Label; $label.Text=$Message; $label.Location=New-Object Drawing.Point(16,16); $label.Size=New-Object Drawing.Size(428,105)
        $cancel=New-Object Windows.Forms.Button; $cancel.Text=$labels.cancel; $cancel.Location=New-Object Drawing.Point(124,140); $cancel.Size=New-Object Drawing.Size(130,32); $cancel.DialogResult=[Windows.Forms.DialogResult]::Cancel
        $proceed=New-Object Windows.Forms.Button; $proceed.Text=$labels.proceed; $proceed.Location=New-Object Drawing.Point(264,140); $proceed.Size=New-Object Drawing.Size(180,32); $proceed.DialogResult=[Windows.Forms.DialogResult]::OK
        $form.Controls.AddRange(@($label,$cancel,$proceed)); $form.CancelButton=$cancel; $form.AcceptButton=$cancel
        return ($form.ShowDialog() -eq [Windows.Forms.DialogResult]::OK)
      } finally { $form.Dispose() }
    }
    function Invoke-BezTrayTick {
      try {
        if ($script:TrayAction -and $script:TrayAction.task.IsCompleted) {
          $action=$script:TrayAction; $script:TrayAction=$null
          try {
            $response=$action.task.GetAwaiter().GetResult()
            try {
              $data=$response.Content.ReadAsStringAsync().GetAwaiter().GetResult() | ConvertFrom-Json
              if ([int]$response.StatusCode -eq 403 -and $data.code -eq 'csrf_mismatch' -and $action.attempt -eq 0) {
                $script:TrayRetry=$action.payload
                if ($script:TrayPoll) { $script:TrayPollStale=$true }
              }
              elseif ([int]$response.StatusCode -eq 409 -and $data.code -ceq 'confirmation_required' -and -not (Get-BezDesktopField $action.payload 'confirmation') -and (Test-BezConfirmation $action.payload $data.confirmation)) {
                if (Show-BezTrayConfirmation ([string]$data.error)) {
                  $confirmed=@{}
                  if ($action.payload -is [Collections.IDictionary]) { foreach($key in $action.payload.Keys){$confirmed[$key]=$action.payload[$key]} }
                  else { foreach($property in $action.payload.PSObject.Properties){$confirmed[$property.Name]=$property.Value} }
                  $confirmed.confirmation=$data.confirmation
                  Start-BezTrayAction $confirmed
                }
              }
              elseif (-not $response.IsSuccessStatusCode -or $data.ok -eq $false) {
                $message=if($data.error){[string]$data.error}elseif($data.detail){[string]$data.detail}else{'Action failed'}
                $script:TrayIcon.ShowBalloonTip(5000,'Bez',$message,[Windows.Forms.ToolTipIcon]::Warning)
              }
            } finally { $response.Dispose() }
          } finally { $action.request.Dispose(); $script:TrayNextPoll=[DateTime]::MinValue }
        }
        if ($script:TrayPoll -and $script:TrayPoll.IsCompleted) {
          $task=$script:TrayPoll; $script:TrayPoll=$null
          $response=$task.GetAwaiter().GetResult()
          try {
            if ($script:TrayPollStale) {
              $script:TrayPollStale=$false
              $script:TrayNextPoll=[DateTime]::MinValue
            } else {
              if (-not $response.IsSuccessStatusCode) { throw 'local state is unavailable' }
              $state=$response.Content.ReadAsStringAsync().GetAwaiter().GetResult() | ConvertFrom-Json
              if ($state.schema -ne $BezDesktopContract.stateSchema -or $state.contractVersion -ne $BezDesktopContract.contractVersion) { throw 'unsupported desktop contract' }
              $script:TrayState=$state
              $label=[string]$state.statusLabel
              $script:TrayIcon.Text=$label.Substring(0,[Math]::Min(63,$label.Length))
              if (-not $script:TrayIcon.ContextMenuStrip -or -not $script:TrayIcon.ContextMenuStrip.Visible) {
                $next=New-Object Windows.Forms.ContextMenuStrip
                Add-BezTrayNodes $next.Items $state.menu
                $old=$script:TrayIcon.ContextMenuStrip; $script:TrayIcon.ContextMenuStrip=$next
                if ($old) { $old.Dispose() }
              }
              if ($script:TrayRetry) { $payload=$script:TrayRetry; $script:TrayRetry=$null; Start-BezTrayAction $payload 1 }
            }
          } finally { $response.Dispose() }
        }
        if (-not $script:TrayPoll -and [DateTime]::UtcNow -ge $script:TrayNextPoll) {
          $script:TrayPollStale=$false
          $script:TrayPoll=$script:TrayHttp.GetAsync($script:TrayBase + '/api/v1/state')
          $script:TrayNextPoll=[DateTime]::UtcNow.AddSeconds(5)
        }
      } catch { $script:TrayIcon.Text='Bez: local agent unavailable'; $script:TrayNextPoll=[DateTime]::UtcNow.AddSeconds(5) }
    }
    $icon.add_DoubleClick({Start-Process ($script:TrayBase + '/')})
    $timer=New-Object Windows.Forms.Timer; $timer.Interval=250
    $timer.add_Tick({Invoke-BezTrayTick})
    Invoke-BezTrayTick
    $timer.Start(); [Windows.Forms.Application]::Run()
  } finally {
    if ($timer) { $timer.Stop(); $timer.Dispose() }
    if ($icon) { if($icon.ContextMenuStrip){$icon.ContextMenuStrip.Dispose()}; $icon.Visible=$false; $icon.Dispose() }
    if ($http) { $http.Dispose() }
    if ($ownsMutex) { $mutex.ReleaseMutex() }
    $mutex.Dispose()
  }
}
`;
}
