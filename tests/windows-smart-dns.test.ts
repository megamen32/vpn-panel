import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { bezSmartDnsCompilerPython } from "../src/bez-smart-dns-core.js";

test("Windows Smart DNS covers both resolver families without disabling IPv6", () => {
  const run = spawnSync("python3", ["-c", bezSmartDnsCompilerPython, "--platform", "windows", "--cache", "C:\\ProgramData\\BezVPN\\dns.db"], {
    input: JSON.stringify({rules:[["proxy",[],["chatgpt.com"]]]}),encoding:"utf8"
  });
  assert.equal(run.status,0,run.stderr);
  const config=JSON.parse(run.stdout);
  const listeners=config.inbounds.filter((item:any)=>item.type==="direct");
  assert.deepEqual(listeners.map((item:any)=>[item.listen,item.listen_port]),[["127.0.0.1",53],["::1",53]]);
  assert.equal(config.inbounds.find((item:any)=>item.type==="tun").interface_name,"Bez Smart DNS");
  assert.deepEqual(config.route.rules[0].inbound,["dns","dns6"]);
  assert.equal(config.dns.rules.some((item:any)=>item.query_type?.includes("AAAA")&&item.action==="predefined"),true);
});


import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { windowsSmartDnsPowerShell, windowsSmartDnsWorkerPowerShell } from "../src/windows-smart-dns.js";

const pwsh=process.env.BEZ_PWSH || "/usr/bin/pwsh";
function controller(body:string):any {
  const dir=mkdtempSync(join(tmpdir(),"bez-smart-dns-"));
  try {
    const source=join(dir,"worker.ps1"), fixture=join(dir,"fixture.ps1");
    writeFileSync(source,windowsSmartDnsWorkerPowerShell);
    writeFileSync(fixture,String.raw`param([string]$Source,[string]$Scratch)
$ErrorActionPreference='Stop'
$tokens=$null;$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($Source,[ref]$tokens,[ref]$errors)
if ($errors.Count) {throw ($errors|Out-String)}
foreach($statement in $ast.EndBlock.Statements) {
  if($statement -is [Management.Automation.Language.FunctionDefinitionAst]){. ([scriptblock]::Create($statement.Extent.Text))}
}
$JournalPath=Join-Path $Scratch 'journal.json'
$script:Adapters=@([pscustomobject]@{InterfaceGuid='11111111-1111-1111-1111-111111111111';InterfaceIndex=7;Status='Up'})
$script:Dns=@{
 'IPv4'=@{servers=@('192.0.2.53');automatic=$true;static=@()}
 'IPv6'=@{servers=@('2001:db8::53','2001:db8::54');automatic=$false;static=@('2001:db8::53','2001:db8::54')}
}
$script:Operations=@();$script:FailSetAt=0;$script:Calls=0;$script:LocalWorks=$true
function Get-NetAdapter {param([switch]$IncludeHidden,[switch]$Physical,$ErrorAction) return $script:Adapters}
function Get-NetRoute {param($InterfaceIndex,$ErrorAction) return [pscustomobject]@{DestinationPrefix='0.0.0.0/0';NextHop='192.0.2.1'}}
function Get-DnsClientServerAddress {
 param($InterfaceIndex,$AddressFamily,$ErrorAction)
 return [pscustomobject]@{InterfaceIndex=$InterfaceIndex;AddressFamily=$AddressFamily;ServerAddresses=@($script:Dns[$AddressFamily].servers)}
}
function Get-ItemProperty {
 param($LiteralPath,$ErrorAction)
 $family=if($LiteralPath -match 'Tcpip6'){'IPv6'}else{'IPv4'}
 return [pscustomobject]@{NameServer=$(if($script:Dns[$family].automatic){''}else{[string]::Join(',',@($script:Dns[$family].static))})}
}
function Set-DnsClientServerAddress {
 param($InputObject,$ServerAddresses,[switch]$ResetServerAddresses,$ErrorAction)
 $script:Calls++
 if($script:FailSetAt -eq $script:Calls){throw 'fixture adapter setter failure'}
 $family=$InputObject.AddressFamily
 if($ResetServerAddresses){$script:Dns[$family]=@{servers=@('192.0.2.53');automatic=$true;static=@()}}
 else {$script:Dns[$family]=@{servers=@($ServerAddresses);automatic=$false;static=@($ServerAddresses)}}
 $script:Operations+=@{family=$family;index=$InputObject.InterfaceIndex;reset=[bool]$ResetServerAddresses;servers=@($ServerAddresses)}
}
function Clear-DnsClientCache {param($ErrorAction)}
function New-BezDnsProtectedFile([string]$Path,[byte[]]$Bytes){[IO.File]::WriteAllBytes($Path,$Bytes)}
function Test-BezDnsLocal($Process){return $script:LocalWorks}
function Resolve-DnsName {param($Name,$Type,[switch]$DnsOnly,[switch]$NoHostsFile,[switch]$QuickTimeout,$ErrorAction); return [pscustomobject]@{IPAddress='127.0.0.1'}}
$journal=[pscustomobject]@{schema='bez.smartdns.journal.v1';entries=@()}
`+body+String.raw`
Write-Output ('BEZ_DNS_RESULT='+(@{dns=$script:Dns;operations=$script:Operations;journal=$journal;result=$result;error=$caught}|ConvertTo-Json -Depth 100 -Compress))
`);
    const run=spawnSync(pwsh,["-NoLogo","-NoProfile","-NonInteractive","-File",fixture,source,dir],{encoding:"utf8",timeout:20000,maxBuffer:1024*1024});
    assert.equal(run.status,0,run.stderr||run.stdout);
    const line=run.stdout.split(/\r?\n/).find(row=>row.startsWith("BEZ_DNS_RESULT="));
    assert.ok(line,run.stdout);
    return JSON.parse(line.slice("BEZ_DNS_RESULT=".length));
  } finally {rmSync(dir,{recursive:true,force:true})}
}

test("Windows native DNS restores DHCP and IPv6 static order using adapter GUID", {skip:!existsSync(pwsh)},()=>{
  const r=controller(String.raw`
Add-BezDnsAdapters $journal
$script:Adapters[0].InterfaceIndex=23
$result=Restore-BezDnsJournal $journal
`);
  assert.deepEqual(r.dns.IPv4.servers,["192.0.2.53"]);
  assert.equal(r.dns.IPv4.automatic,true);
  assert.deepEqual(r.dns.IPv6.servers,["2001:db8::53","2001:db8::54"]);
  assert.equal(r.dns.IPv6.automatic,false);
  assert.deepEqual(r.operations.slice(-2).map((x:any)=>[x.index,x.reset]),[[23,true],[23,false]]);
  assert.equal(r.result.pending,0);
  assert.equal(r.journal.entries.length,0);
});

test("partial DNS activation failure rolls back the already changed family", {skip:!existsSync(pwsh)},()=>{
  const r=controller(String.raw`
$script:FailSetAt=2
try {Invoke-BezDnsActivation $journal @{} $null} catch {$caught=$_.Exception.Message}
`);
  assert.match(r.error,/fixture adapter setter failure/);
  assert.deepEqual(r.dns.IPv4.servers,["192.0.2.53"]);
  assert.equal(r.dns.IPv4.automatic,true);
  assert.deepEqual(r.dns.IPv6.servers,["2001:db8::53","2001:db8::54"]);
  assert.equal(r.journal.entries.length,0);
});

test("DNS restoration preserves a later owner and still restores the owned family", {skip:!existsSync(pwsh)},()=>{
  const r=controller(String.raw`
Add-BezDnsAdapters $journal
$script:Dns.IPv4=@{servers=@('9.9.9.9');automatic=$false;static=@('9.9.9.9')}
$result=Restore-BezDnsJournal $journal
`);
  assert.deepEqual(r.dns.IPv4.servers,["9.9.9.9"]);
  assert.deepEqual(r.dns.IPv6.servers,["2001:db8::53","2001:db8::54"]);
  assert.equal(r.result.conflicts.length,1);
  assert.equal(r.journal.entries.length,0);
});

test("a dead local resolver cannot change DNS settings", {skip:!existsSync(pwsh)},()=>{
  const r=controller(String.raw`
$script:LocalWorks=$false
try {Invoke-BezDnsActivation $journal @{} $null} catch {$caught=$_.Exception.Message}
`);
  assert.match(r.error,/Local DNS listener failed/);
  assert.equal(r.operations.length,0);
});

test("generated Smart DNS client parses without using global Python", {skip:!existsSync(pwsh)},()=>{
  const dir=mkdtempSync(join(tmpdir(),"bez-smart-dns-client-"));
  try {
    const file=join(dir,"client.ps1");
    const content=windowsSmartDnsPowerShell();
    writeFileSync(file,content);
    const parser=join(dir,"parse.ps1");
    writeFileSync(parser,'param([string]$Source)\n$e=$null;$t=$null;$null=[Management.Automation.Language.Parser]::ParseFile($Source,[ref]$t,[ref]$e);if($e.Count){$e|Out-String;exit 1}');
    const run=spawnSync(pwsh,["-NoProfile","-NonInteractive","-File",parser,file],{encoding:"utf8",timeout:10000});
    assert.equal(run.status,0,run.stderr||run.stdout);
    assert.equal(/[^\x00-\x7f]/.test(content),false);
  } finally {rmSync(dir,{recursive:true,force:true})}
});


test("failed effective Windows DNS readback rolls the settings back", {skip:!existsSync(pwsh)},()=>{
  const r=controller(String.raw`
function Resolve-DnsName {param($Name,$Type,[switch]$DnsOnly,[switch]$NoHostsFile,[switch]$QuickTimeout,$ErrorAction); return [pscustomobject]@{IPAddress='192.0.2.99'}}
try{Invoke-BezDnsActivation $journal @{} $null}catch{$caught=$_.Exception.Message}
`);
  assert.match(r.error,/Windows is not using the local DNS resolver/);
  assert.equal(r.dns.IPv4.automatic,true);
  assert.deepEqual(r.dns.IPv6.servers,["2001:db8::53","2001:db8::54"]);
  assert.equal(r.journal.entries.length,0);
});
test("removed adapters retain recovery entries without changing other adapters", {skip:!existsSync(pwsh)},()=>{
  const r=controller(String.raw`
Add-BezDnsAdapters $journal
$script:Adapters=@()
$result=Restore-BezDnsJournal $journal
`);
  assert.equal(r.result.pending,2);
  assert.equal(r.result.failed,0);
  assert.equal(r.journal.entries.length,2);
  assert.equal(r.operations.length,2);
});


test("privileged requests reject arbitrary configuration and executable fields", {skip:!existsSync(pwsh)},()=>{
  const r=controller(String.raw`
$request=[pscustomobject]@{schema='bez.smartdns.request.v1';id=('a'*32);enabled=$true;socksPort=28108;healthMode='warn';rules=@();executable='C:\Users\fixture\evil.exe';outbounds=@()}
try{Assert-BezDnsRequest $request}catch{$caught=$_.Exception.Message}
`);
  assert.match(r.error,/Unsupported Smart DNS request field/);
  assert.equal(r.operations.length,0);
});
test("privileged requests reject privileged upstream ports", {skip:!existsSync(pwsh)},()=>{
  const r=controller(String.raw`
$request=[pscustomobject]@{schema='bez.smartdns.request.v1';id=('a'*32);enabled=$true;socksPort=80;healthMode='warn';rules=@()}
try{Assert-BezDnsRequest $request}catch{$caught=$_.Exception.Message}
`);
  assert.match(r.error,/Invalid Smart DNS request settings/);
  assert.equal(r.operations.length,0);
});
test("domain input cannot inject Python or sing-box configuration",()=>{
  const run=spawnSync("python3",["-c",bezSmartDnsCompilerPython,"--platform","windows","--cache","fixed-cache.db"],{
    input:JSON.stringify({rules:[["proxy",[],["example.com\n__import__('os').system('anything')"]]],outbounds:[{type:"direct",bind_interface:"foreign"}]}),encoding:"utf8"
  });
  assert.equal(run.status,1);
  assert.match(run.stderr,/invalid Smart DNS domain/);
  assert.equal(run.stdout,"");
});

test("a failed DNS restore keeps the resolver alive until recovery succeeds", {skip:!existsSync(pwsh)},()=>{
  const r=controller(String.raw`
$Root=$Scratch
$script:Stopped=0
function Stop-BezDnsProcess($Process){$script:Stopped++}
[IO.File]::WriteAllText((Join-Path $Root 'process.json'),'{}')
Add-BezDnsAdapters $journal
$script:FailSetAt=3
$first=Complete-BezDnsShutdown $journal ([pscustomobject]@{Id=123})
$firstStopped=$script:Stopped
$receiptRetained=Test-Path -LiteralPath (Join-Path $Root 'process.json')
$script:FailSetAt=0
$second=Complete-BezDnsShutdown $journal ([pscustomobject]@{Id=123})
$result=@{first=$first;firstStopped=$firstStopped;receiptRetained=$receiptRetained;second=$second;stopped=$script:Stopped;receiptRemains=(Test-Path -LiteralPath (Join-Path $Root 'process.json'))}
`);
  assert.equal(r.result.first.failed,1);
  assert.equal(r.result.firstStopped,0);
  assert.equal(r.result.receiptRetained,true);
  assert.equal(r.result.second.failed,0);
  assert.equal(r.result.stopped,1);
  assert.equal(r.result.receiptRemains,false);
  assert.equal(r.dns.IPv4.automatic,true);
  assert.deepEqual(r.dns.IPv6.servers,["2001:db8::53","2001:db8::54"]);
});
