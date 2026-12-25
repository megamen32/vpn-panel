# Runs the packed installer the way a person does, by its own file name, and
# closes the browser that it opens. Dot-sourced by the installer acceptance.
. (Join-Path $PSScriptRoot 'windows-native-browser-ownership.ps1')
function Invoke-PackedInstaller([string]$Installer,[int]$Seconds){
 if(-not $IsWindows -or $env:GITHUB_ACTIONS -cne 'true' -or $env:RUNNER_ENVIRONMENT -cne 'github-hosted'){throw 'The installer is run only on a disposable GitHub-hosted Windows runner'}
 $browserNames=@('msedge.exe','chrome.exe','firefox.exe','iexplore.exe')
 if(@(Get-CimInstance Win32_Process|Where-Object {$_.Name -in $browserNames}).Count){throw 'A browser is already open, so the one of the installer cannot be told from it'}
 $started=[DateTime]::UtcNow
 $session=[Diagnostics.Process]::GetCurrentProcess().SessionId
 $info=[Diagnostics.ProcessStartInfo]::new();$info.FileName=$Installer;$info.UseShellExecute=$false;$info.CreateNoWindow=$true
 $process=[Diagnostics.Process]::Start($info)
 $result=[ordered]@{exitCode=$null;reason='';processStopped=$false;browserStopped=$false}
 try{
  if($process.WaitForExit($Seconds*1000)){$result.exitCode=$process.ExitCode}
  if($result.exitCode -ne 0){
   # The window with the reason waits for a person; the file beside the client holds the same words.
   $file=Get-ChildItem -Path (Join-Path ([IO.Path]::GetTempPath()) 'ns*.tmp\native\error.txt') -ErrorAction SilentlyContinue|Sort-Object LastWriteTimeUtc|Select-Object -Last 1
   if($file){$result.reason=[IO.File]::ReadAllText($file.FullName)}
  }
 }finally{
  if(-not $process.HasExited){$process.Kill($true);[void]$process.WaitForExit(5000)}
  $result.processStopped=$process.HasExited
  $process.Dispose()
 }
 # The browser starts helpers while it is being closed, so look again until nothing new appears.
 $owned=@();$deadline=[DateTime]::UtcNow.AddSeconds(20);$quiet=0
 do{
  Start-Sleep -Milliseconds 750
  $new=@(Get-CimInstance Win32_Process|Where-Object {$_.Name -in $browserNames -and $_.SessionId -eq $session -and $_.CreationDate.ToUniversalTime() -ge $started})
  $choice=Select-OwnedBrowsers $new $owned
  $owned=$choice.owned
  foreach($id in $choice.close){
   $browser=Get-Process -Id $id -ErrorAction SilentlyContinue
   if($browser -and $browser.StartTime.ToUniversalTime() -ge $started){try{$browser.Kill($true)}catch{};[void]$browser.WaitForExit(5000);$browser.Dispose()}
  }
  $quiet=if($new.Count){0}else{$quiet+1}
 }while($quiet -lt 2 -and [DateTime]::UtcNow -lt $deadline)
 $result.browserStopped=$quiet -ge 2
 return [pscustomobject]$result
}
