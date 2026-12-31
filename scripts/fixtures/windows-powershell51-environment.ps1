function Set-BezWindowsPowerShell51Environment([Diagnostics.ProcessStartInfo]$Start) {
 if(-not $env:SystemRoot -or -not [IO.Path]::IsPathFullyQualified($Start.FileName)){return}
 $path=[IO.Path]::GetFullPath($Start.FileName)
 foreach($system in @('System32','Sysnative')){
  $expected=[IO.Path]::GetFullPath([IO.Path]::Combine($env:SystemRoot,$system,'WindowsPowerShell','v1.0','powershell.exe'))
  if([StringComparer]::OrdinalIgnoreCase.Equals($path,$expected)){
   [void]$Start.Environment.Remove('PSModulePath')
   return
  }
 }
}
