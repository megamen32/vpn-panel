$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot '../../scripts/fixtures/windows-installer-browser-ownership.ps1')
$start=[DateTime]::UtcNow
function Row([int]$Id,[int]$Parent,[int]$Ms,[string]$Name,[string]$Line='', [int]$Session=1){
 [pscustomobject]@{ProcessId=$Id;ParentProcessId=$Parent;CreationDate=$start.AddMilliseconds($Ms);Name=$Name;CommandLine=$Line;SessionId=$Session}
}
$owned=@{};$names=@('msedge.exe')
$root=Row 11 0 10 msedge.exe 'msedge.exe "http://127.0.0.1:28110/"'
$middle=Row 12 11 20 broker.exe
$renderer=Row 13 12 30 msedge.exe 'msedge.exe --type=renderer'
$foreign=Row 14 0 11 msedge.exe 'msedge.exe "http://127.0.0.1:281101/"'
$outside=Row 15 11 21 msedge.exe 'http://127.0.0.1:28110/' 2
Update-InstallerBrowserOwnership @($renderer,$middle,$root,$foreign,$outside) $owned $start 1 $names
if($owned.Count -ne 3 -or -not $owned.ContainsKey(13)){throw 'Only the URL root and its recursive same-session descendants should be owned'}
Update-InstallerBrowserOwnership @($renderer) $owned $start 1 $names
if(-not $owned.ContainsKey(13)){throw 'Previously seen descendant lost ownership when root exited'}
$reused=Row 12 0 50 unrelated.exe
$child=Row 16 12 51 msedge.exe
Update-InstallerBrowserOwnership @($child,$reused,$renderer) $owned $start 1 $names
if($owned.ContainsKey(12) -or $owned.ContainsKey(16)){throw 'A reused parent PID conferred ownership'}
$installer=Row 21 0 54 Bez.exe
$installerChild=Row 22 21 55 msedge.exe
Update-InstallerBrowserOwnership @($installer,$installerChild) $owned $start 1 $names @(21)
if(-not $owned.ContainsKey(22)){throw 'Verified installer subtree did not confer ownership'}
'Browser ownership tests passed'
