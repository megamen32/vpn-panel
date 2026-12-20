param([string]$Root,[string]$Scratch)
$ErrorActionPreference='Stop'
if($PSVersionTable.PSEdition -ne 'Desktop'){throw 'Production bootstrap requires Windows PowerShell Desktop'}
. (Join-Path $Root 'rust/bez-autoheal/crates/bez-agent/src/runtime_cli/windows-shortcut.ps1')
$original=[Environment]::CurrentDirectory
$directory=Join-Path $Scratch ('bez-ps5-'+[Guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($directory)
Push-Location -LiteralPath $directory
try{
 [Environment]::CurrentDirectory=$directory
 Initialize-BezShellLink
 if([Environment]::CurrentDirectory -cne $directory -or (Get-Location).Path -cne $directory){throw 'Compiler did not restore its caller directory'}
 $target=Join-Path $PSHOME 'powershell.exe'
 $suffix=[string]([char]0x0422)+[char]0x0435+[char]0x0441+[char]0x0442
 $launcher=Join-Path $directory ($suffix+'.ps1')
 $link=Join-Path $directory ($suffix+'.lnk')
 [IO.File]::WriteAllText($launcher,'# Inert fixture, never executed.')
 $arguments='-NoLogo -File "{0}" web' -f $launcher
 [BezShellLink]::Save($link,$target,$arguments,$directory)
 $roundTrip=[BezShellLink]::Read($link)
 if($roundTrip.Arguments -cne $arguments -or $roundTrip.WorkingDirectory -cne $directory){throw 'PowerShell 5 shortcut lost its Unicode arguments'}
 Write-Host 'PowerShell 5 shortcut compilation and Unicode round trip passed.'
}finally{
 [Environment]::CurrentDirectory=$original
 Pop-Location
 Remove-Item -LiteralPath $directory -Recurse -Force
}
