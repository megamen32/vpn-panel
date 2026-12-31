param(
  [Parameter(Mandatory=$true)][ValidateSet('before','active','after')][string]$Phase,
  [Parameter(Mandatory=$true)][string]$OutputPath,
  [uri]$SelectedUrl,
  [uri]$DirectUrl
)
$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT') { throw 'Windows resolver and route snapshot requires Windows' }
if (Test-Path -LiteralPath $OutputPath) { throw 'Refusing to overwrite an existing receipt' }
if ($Phase -eq 'active') {
  foreach ($url in @($SelectedUrl,$DirectUrl)) {
    if (-not $url -or -not $url.IsAbsoluteUri -or $url.Scheme -ne 'https' -or $url.UserInfo) {
      throw 'Active snapshot requires two absolute HTTPS probe URLs without credentials'
    }
  }
  if ($SelectedUrl.DnsSafeHost -ieq $DirectUrl.DnsSafeHost) { throw 'Probe hostnames must differ' }
}
function Test-BezHttps([uri]$Url) {
  # Do not let curl's environment proxies hide a routing failure.
  $status = & "$env:SystemRoot\System32\curl.exe" --disable --noproxy '*' --silent --show-error --output NUL --write-out '%{http_code}' --connect-timeout 8 --max-time 15 -- $Url.AbsoluteUri
  return ($LASTEXITCODE -eq 0 -and $status -match '^[23][0-9][0-9]$')
}
$activeRoutes = @(Get-NetRoute -PolicyStore ActiveStore)
$defaultIds = @($activeRoutes | Where-Object { $_.DestinationPrefix -in @('0.0.0.0/0','::/0') } | Select-Object -ExpandProperty InterfaceIndex -Unique)
$adapters = @(Get-NetAdapter -Physical -IncludeHidden | Where-Object { $_.Status -eq 'Up' -and $_.InterfaceIndex -in $defaultIds })
$dns = @(foreach ($adapter in $adapters) {
  $guid = ([guid]$adapter.InterfaceGuid).ToString('B')
  foreach ($family in @('IPv4','IPv6')) {
    $stack = if ($family -eq 'IPv4') { 'Tcpip' } else { 'Tcpip6' }
    $key = "HKLM:\SYSTEM\CurrentControlSet\Services\$stack\Parameters\Interfaces\$guid"
    $origin = if ((Get-ItemProperty -LiteralPath $key -ErrorAction Stop).NameServer) { 'static' } else { 'dhcp' }
    $setting = Get-DnsClientServerAddress -InterfaceIndex $adapter.InterfaceIndex -AddressFamily $family
    [ordered]@{ guid=$guid; family=$family; origin=$origin; servers=@($setting.ServerAddresses | Where-Object { $_ }) }
  }
})
$routes = @($activeRoutes | ForEach-Object {
  [ordered]@{prefix=[string]$_.DestinationPrefix; interface=[string]$_.InterfaceAlias; nextHop=[string]$_.NextHop; metric=[int]$_.RouteMetric}
})
$snapshot = [ordered]@{ dns=$dns; routes=$routes }
if ($Phase -eq 'active') {
  $snapshot['selectedAnswers'] = @(Resolve-DnsName -Name $SelectedUrl.DnsSafeHost -Type A -DnsOnly -NoHostsFile -QuickTimeout |
    Where-Object { $_.IPAddress } | Select-Object -ExpandProperty IPAddress -Unique)
  $snapshot['selectedHttps'] = Test-BezHttps $SelectedUrl
  $snapshot['directHttps'] = Test-BezHttps $DirectUrl
}
$json = ConvertTo-Json -InputObject $snapshot -Depth 8
[IO.File]::WriteAllText([IO.Path]::GetFullPath($OutputPath), $json, [Text.UTF8Encoding]::new($false))
