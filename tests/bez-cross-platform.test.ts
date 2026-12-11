import assert from "node:assert/strict";
import test from "node:test";
import { spawnSync } from "node:child_process";
import { runInNewContext } from "node:vm";
import { BEZ_DASHBOARD_HTML } from "../src/bez-web-ui.js";
import { BEZ_SMART_DNS_PORTS, bezSmartDnsCompilerPython } from "../src/bez-smart-dns-core.js";
import { renderBezPac } from "../src/bez-pac.js";
import { macosBezWebUiPython } from "../src/macos-installer.js";
import { bezWindowsInstallerScript } from "../src/windows-installer.js";

test("both desktop bootstraps embed the exact same web dashboard", () => {
  const mac=macosBezWebUiPython(JSON.stringify("https://vpn.example.test"),JSON.stringify("test-token"));
  const win=bezWindowsInstallerScript("https://vpn.example.test","test-token");
  const macBlob=mac.match(/DESKTOP_PAGE = _bez_dashboard_base64\.b64decode\("([A-Za-z0-9+/=]+)"\)/);
  const winBlob=win.match(/\$DashboardHtmlB64 = '([A-Za-z0-9+/=]+)'/);
  assert.ok(macBlob);assert.ok(winBlob);
  assert.equal(Buffer.from(macBlob[1],"base64").toString("utf8"),BEZ_DASHBOARD_HTML);
  assert.equal(macBlob[1],winBlob[1]);
  const script=BEZ_DASHBOARD_HTML.match(/<script>([\s\S]*?)<\/script>/)?.[1];
  assert.ok(script);
  const result=spawnSync(process.execPath,["--check","--input-type=commonjs"],{input:script,encoding:"utf8"});
  assert.equal(result.status,0,result.stderr);
  assert.match(BEZ_DASHBOARD_HTML,/\/api\/v1\/actions/);
  assert.match(BEZ_DASHBOARD_HTML,/\/api\/quick-setup/);
  assert.match(BEZ_DASHBOARD_HTML,/proxyDiagnostics/);
});

test("first-open dashboard shows the route, visual signals, chart, and three business scenarios", () => {
  for (const id of ["dashboard-hero", "route-map", "quality-latency", "quality-speed", "latency-chart", "latency-line", "speed-chart", "speed-line", "route-count", "route-working", "route-active"]) {
    assert.match(BEZ_DASHBOARD_HTML, new RegExp('id="' + id + '"|class="' + id + '"'), id);
  }
  assert.match(BEZ_DASHBOARD_HTML, /Нужен интернет/);
  assert.match(BEZ_DASHBOARD_HTML, /Стало медленно/);
  assert.match(BEZ_DASHBOARD_HTML, /Сайт не открывается/);
  assert.match(BEZ_DASHBOARD_HTML, /Цепочка подключения/);
});

test("shared dashboard provides the connection scope rendered by its state handler", () => {
  assert.match(BEZ_DASHBOARD_HTML, /id="fact-scope"/);
  assert.match(BEZ_DASHBOARD_HTML, /\$\("fact-scope"\)\.textContent=/);
});

test("PAC delegates all public host routing to the same local HTTP inbound",()=>{
  const sandbox={FindProxyForURL:undefined as unknown as (url:string,host:string)=>string};
  runInNewContext(renderBezPac(28109),sandbox);
  for(const host of ["chatgpt.com","google.com","example.ru","10.77.0.40","api.openai.com"]){
    assert.equal(sandbox.FindProxyForURL("https://"+host,host),"PROXY 127.0.0.1:28109");
  }
  for(const host of ["localhost","localhost.","foo.localhost","127.0.0.1","[::1]","intranet"]){
    assert.equal(sandbox.FindProxyForURL("http://"+host,host),"DIRECT");
  }
});

test("the same Smart DNS compiler emits macOS and Windows configs without credentials",()=>{
  const payload={base:{routing:{rules:[
    {domain:["full:direct.example"],outboundTag:"direct"},
    {domain:["domain:chatgpt.com"],balancerTag:"bez-ai-us"},
    {domain:["full:blocked.example"],outboundTag:"block"},
  ]},outbounds:[{settings:{secret:"DO_NOT_COPY"}}]},seedDomains:["openai.com"]};
  const build=(platform:"macos"|"windows")=>{
    const result=spawnSync("python3",["-c",bezSmartDnsCompilerPython,"--platform",platform,"--cache","bez-cache.db","--socks-port","28108"],{input:JSON.stringify(payload),encoding:"utf8",timeout:5000});
    assert.equal(result.status,0,result.stderr);
    assert.doesNotMatch(result.stdout,/DO_NOT_COPY/);
    return JSON.parse(result.stdout);
  };
  const mac=build("macos"),win=build("windows");
  assert.equal(mac.inbounds[0].listen_port,BEZ_SMART_DNS_PORTS.macos);
  assert.equal(win.inbounds[0].listen_port,BEZ_SMART_DNS_PORTS.windows);
  mac.inbounds[0].listen_port=win.inbounds[0].listen_port;
  // The native listener/TUN attachment differs; routing policy remains the same.
  const windowsPolicy=structuredClone(win);
  assert.deepEqual(windowsPolicy.inbounds.splice(1,1),[{type:"direct",tag:"dns6",listen:"::1",listen_port:53}]);
  assert.equal(windowsPolicy.inbounds[1].interface_name,"Bez Smart DNS");
  delete windowsPolicy.inbounds[1].interface_name;
  assert.deepEqual(windowsPolicy.route.rules[0].inbound,["dns","dns6"]);
  windowsPolicy.route.rules[0].inbound=["dns"];
  assert.deepEqual(windowsPolicy.route.rules.splice(1,1),[{inbound:["sites"],port:[53],action:"hijack-dns"}]);
  assert.deepEqual(mac,windowsPolicy);
  assert.equal(win.inbounds[0].listen,"127.0.0.1");
  assert.equal(win.outbounds.find((row:{tag:string})=>row.tag==="xray").server_port,28108);
  assert.deepEqual(win.dns.rules[1],{domain:["direct.example"],action:"route",server:"upstream"});
  assert.ok(win.dns.rules.some((row:{domain?:string[];answer?:string[]})=>row.domain?.includes("chatgpt.com")&&row.answer?.includes("*. 5 IN A 203.0.113.1")));
});


test("Windows public diagnostics distinguish 403 from transport failure without authenticating Codex",()=>{
  const generated=bezWindowsInstallerScript("https://vpn.example.test","test-token");
  assert.match(generated,/function Invoke-BezServiceProbe/);
  assert.match(generated,/process-default/);
  assert.match(generated,/no_http_response/);
  assert.match(generated,/codexSession='not_tested';webSocket='not_tested'/);
  assert.match(BEZ_DASHBOARD_HTML,/HTTP 403/);
});
