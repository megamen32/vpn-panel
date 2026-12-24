# Pure: which of the seen browser processes belong to the page that the
# installer opened, and which of them to close. No process is read or stopped here.
#
# A process belongs to the page when its command line carries the page address or
# when its parent belongs to the page. Helpers that the browser starts while it is
# being closed carry neither, so they count only after such a page was seen.
function Select-OwnedBrowsers([object[]]$Processes,[int[]]$Owned) {
 $page='http://127\.0\.0\.1:28110/?(?:["\s]|$)'
 $helper='--(?:type=|no-startup-window|from-ie-to-edge)'
 $known=@($Owned)
 do {
  $added=@($Processes|Where-Object {
   [int]$_.ProcessId -notin $known -and ([string]$_.CommandLine -match $page -or [int]$_.ParentProcessId -in $known)
  }|ForEach-Object {[int]$_.ProcessId})
  $known+=$added
 }while($added.Count)
 $helpers=@(if($known.Count){$Processes|Where-Object {[int]$_.ProcessId -notin $known -and [string]$_.CommandLine -match $helper}|ForEach-Object {[int]$_.ProcessId}})
 $all=@($known+$helpers)
 return @{owned=$all;close=@($Processes|Where-Object {[int]$_.ProcessId -in $all}|ForEach-Object {[int]$_.ProcessId})}
}
