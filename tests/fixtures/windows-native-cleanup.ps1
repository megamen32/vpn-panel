param([string]$SourceRoot,[string]$Temporary)
$ErrorActionPreference='Stop'
function Assert-True($Value,[string]$Message){if(-not $Value){throw $Message}}
function Import-Function([string]$Path,[string]$Name){
 $tokens=$null;$errors=$null
 $ast=[Management.Automation.Language.Parser]::ParseFile($Path,[ref]$tokens,[ref]$errors)
 Assert-True ($errors.Count -eq 0) ('PowerShell parse failed: '+$Name)
 $found=@($ast.FindAll({param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq $Name},$true))
 Assert-True ($found.Count -eq 1) ('Expected one cleanup function: '+$Name)
 return [scriptblock]::Create($found[0].Extent.Text)
}
$installer=Join-Path $SourceRoot 'scripts/test-windows-native-installer.ps1'
. (Import-Function $installer 'Get-InstallerAppRoot')
. (Import-Function $installer 'Stop-InstallerOwnedProcesses')
. (Import-Function $installer 'Restore-InstallerNetworkSnapshot')

$app=Join-Path $Temporary 'app'
[void][IO.Directory]::CreateDirectory((Join-Path $app 'runtime'))
$ours=[pscustomobject]@{pid=4101;executable=(Join-Path $app 'runtime/bez.exe')}
$stranger=[pscustomobject]@{pid=4102;executable=(Join-Path $Temporary 'elsewhere/other.exe')}

# A program of the client is stopped by its own identity, and the exit is
# confirmed before the machine is called clean.
$stopped=[Collections.Generic.List[int]]::new()
$script:running=@{4101=$true}
$stop={param($processId) $script:stopped.Add([int]$processId);$script:running.Remove([int]$processId)}
$list={ @($script:running.Keys) }
$survivors=@(Stop-InstallerOwnedProcesses $app @($ours,$stranger) $stop $list 2)
Assert-True ($survivors.Count -eq 0) 'A stopped program of the client was reported as alive'
Assert-True ($script:stopped.Contains(4101)) 'The program of the client was not stopped'
Assert-True (-not $script:stopped.Contains(4102)) 'A program of another program was stopped'

# The cleanup waits until the program is really gone.
$polls=0
$script:polls=0
$stop={param($processId) }
$list={ $script:polls++; if($script:polls -lt 3){return @(5101)};return @() }
$survivors=@(Stop-InstallerOwnedProcesses $app @([pscustomobject]@{pid=5101;executable=(Join-Path $app 'runtime/bez.exe')}) $stop $list 3)
Assert-True ($survivors.Count -eq 0) 'A program that ended was reported as alive'
Assert-True ($script:polls -ge 3) 'The cleanup did not wait for the program to end'

# A program that survives the stop is named, so the caller keeps the isolation.
$survivors=@(Stop-InstallerOwnedProcesses $app @([pscustomobject]@{pid=6101;executable=(Join-Path $app 'runtime/bez.exe')}) $stop { @([int]6101) } 1)
Assert-True ($survivors.Count -eq 1) 'A program that survived the cleanup was not reported'
Assert-True ($survivors[0].StartsWith('6101 ')) 'The program that survived was not named by its pid and program'

# The network of the machine is given back exactly as it was.
$hosts=Join-Path $Temporary 'hosts'
[IO.File]::WriteAllText($hosts,"127.0.0.1 before`n")
$before=[IO.File]::ReadAllBytes($hosts)
$given=[Collections.Generic.List[string]]::new()
$restoreValue={param($saved) $script:given.Add([string]$saved.name)}
[IO.File]::WriteAllText($hosts,"127.0.0.1 after`n")
$changed=[IO.File]::ReadAllBytes($hosts)
Assert-True ([Convert]::ToBase64String($before) -cne [Convert]::ToBase64String($changed)) 'The fixture did not change the hosts file'
$snapshot=[ordered]@{hosts=$before;proxy=@([pscustomobject]@{name='ProxyEnable'},[pscustomobject]@{name='ProxyServer'});startup=[pscustomobject]@{name='BezVPN'}}
$restored=Restore-InstallerNetworkSnapshot $snapshot $hosts $restoreValue
Assert-True ($restored -eq $true) 'The network was not given back'
Assert-True ([Convert]::ToBase64String([IO.File]::ReadAllBytes($hosts)) -ceq [Convert]::ToBase64String($before)) 'The hosts file was not given back'
Assert-True ($script:given.Count -eq 3) 'The proxy and the start with Windows of the machine were not given back'

# A client that is still running keeps the isolation.
[IO.File]::WriteAllText($hosts,"127.0.0.1 after`n")
$script:given.Clear()
$restored=Restore-InstallerNetworkSnapshot $snapshot $hosts $restoreValue $false
Assert-True ($restored -eq $false) 'The isolation was given back while a client was running'
Assert-True ([Convert]::ToBase64String([IO.File]::ReadAllBytes($hosts)) -ceq [Convert]::ToBase64String($changed)) 'The hosts file was changed while a client was running'
Assert-True ($script:given.Count -eq 0) 'The proxy was changed while a client was running'
@{schema='bez.windows.native.cleanup.acceptance.v1';ownedProcessStopped=$true;strangerUntouched=$true;exitConfirmed=$true;survivorNamed=$true;networkGivenBack=$true;isolationKept=$true}|ConvertTo-Json -Compress
