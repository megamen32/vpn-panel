# The caller uses this only on a fresh isolated runner. Store PID + birth time,
# not PID alone; only a surviving, independently confirmed parent confers ownership.
function Update-InstallerBrowserOwnership($Rows,$Owned,[DateTime]$Started,[int]$Session,$BrowserNames,[int[]]$InstallerPids=@()) {
 $candidates=@($Rows | Where-Object {$_.SessionId -eq $Session -and $_.CreationDate.ToUniversalTime() -ge $Started})
 foreach($row in $candidates){
  $id=[int]$row.ProcessId
  $born=$row.CreationDate.ToUniversalTime()
  if($Owned.ContainsKey($id) -and $Owned[$id] -ne $born){$Owned.Remove($id)}
  if($id -in $InstallerPids -or ($row.Name -in $BrowserNames -and $row.CommandLine -cmatch '(?:^|[\s"])http://127\.0\.0\.1:28110/?(?:[\s"]|$)')){$Owned[$id]=$born}
 }
 $live=@{};foreach($row in $candidates){$live[[int]$row.ProcessId]=$row.CreationDate.ToUniversalTime()}
 do {
  $changed=$false
  foreach($row in $candidates){
   $parent=[int]$row.ParentProcessId;$id=[int]$row.ProcessId;$born=$live[$id]
   if(-not $Owned.ContainsKey($id) -and $Owned.ContainsKey($parent) -and $live.ContainsKey($parent) -and
      $Owned[$parent] -eq $live[$parent] -and $live[$parent] -lt $born){$Owned[$id]=$born;$changed=$true}
  }
 }while($changed)
}
