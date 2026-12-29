import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import test from "node:test";
import { readFileSync } from "node:fs";

// The page that every client serves.
const web = readFileSync(new URL("../rust/bez-autoheal/crates/bez-agent/src/web/assets/advanced.html", import.meta.url), "utf8");
test("dashboard shows all connection methods, recommended pair, and independent routing profile", () => {
  assert.match(web, /id="mode-recommendation"[\s\S]*Smart \+ Smart DNS/);
  assert.match(web, /Способ подключения[\s\S]*Профиль маршрутизации/);
  for (const mode of ["off", "local", "global", "vpn", "smart-dns"]) {
    const button = new RegExp('data-connection="' + mode + '"[^>]*>[\\s\\S]*?<span class="mode-description">[^<]+<\\/span><\\/button>');
    assert.match(web, button);
  }
  assert.match(web, /id="routing-profile" aria-describedby="routing-profile-help"/);
  assert.match(web, /class="primary" id="cli-update-now"/);
  assert.match(web, /id="cli-auto-update-label"/);
  assert.match(web, /request\("\/api\/cli-update", \{install: true\}\)/);
});
function execute(fn: string, assertions: string) {
  const start = web.indexOf("function " + fn + "(");
  const end = web.indexOf("\n}", start) + 2;
  assert.ok(start >= 0 && end > start);
  const dom = [
    "const assert = require('node:assert/strict');",
    "const nodes = {};",
    "const document = {getElementById: id => nodes[id] ??= {textContent:'',dataset:{},attributes:{},disabled:false,classes:new Set(),setAttribute(k,v){this.attributes[k]=v},classList:{toggle(k,v){if(v) this.owner.classes.add(k);else this.owner.classes.delete(k)},owner:null}}};",
    "const original = document.getElementById; document.getElementById = id=>{const node=original(id);node.classList.owner=node;return node};",
    "let cliUpdateState = null; const formatChecked = x=>x; const location={reload(){}};",
  ].join("\n");
  const r = spawnSync(process.execPath, ["-e", dom + "\n" + web.slice(start, end) + "\n" + assertions], {encoding: "utf8"});
  assert.equal(r.status, 0, r.stderr);
}
test("update button and toggle respond to availability, busy state and current version", () => execute("renderCliUpdate", [
  "renderCliUpdate({currentVersion:'1.1.20',latestVersion:'1.1.21',updateAvailable:true,autoUpdateEnabled:true,state:'available'});",
  "assert(nodes['cli-update-now'].classes.has('primary'));",
  "assert.equal(nodes['cli-auto-update'].attributes['aria-pressed'],'true');",
  "assert.equal(nodes['cli-auto-update-label'].textContent,'Автообновление вкл.');",
  "renderCliUpdate({currentVersion:'1.1.20',latestVersion:'1.1.21',updateAvailable:true,autoUpdateEnabled:false,state:'updating'});",
  "assert.equal(nodes['cli-update-now'].disabled,true);",
  "assert.equal(nodes['cli-update-status'].dataset.tone,'pending');",
  "renderCliUpdate({currentVersion:'1.1.21',latestVersion:'1.1.21',updateAvailable:false,autoUpdateEnabled:false,state:'checked'});",
  "assert(nodes['cli-update-now'].classes.has('secondary'));",
  "assert(!nodes['cli-update-now'].classes.has('primary'));",
  "assert.equal(nodes['cli-update-status'].dataset.tone,'ok');",
].join("\n")));
test("recommendation becomes active only when Smart and running Smart DNS are both selected", () => execute("renderModeGuidance", [
  "renderModeGuidance({running:true,smartDns:{running:true}},'smart','smart-dns');",
  "assert(nodes['mode-recommendation'].classes.has('is-active'));",
  "assert.equal(nodes['mode-recommendation-state'].textContent,'Сейчас включено');",
  "renderModeGuidance({running:true,smartDns:{running:true}},'all','smart-dns');",
  "assert(!nodes['mode-recommendation'].classes.has('is-active'));",
  "renderModeGuidance({running:true,smartDns:{running:false}},'smart','global');",
  "assert(!nodes['mode-recommendation'].classes.has('is-active'));",
].join("\n")));

test("the main page draws the whole connection, else its present server, and discards late answers", async () => {
  const body = web.slice(web.indexOf("function dashboardTrend("), web.indexOf("function dashboardGroupTabs("));
  const view = {trendKey:"", period:6, request:0, loadedAt:0};
  const jobs: Array<{params:URLSearchParams, resolve:(value:unknown)=>void}> = [];
  const cells = new Map<string, any>();
  const load = new Function("dashboardHistory", "activePage", "request", "dashboardPlotState", "dashboardEmpty", "historyPlot", "friendlyEndpointName", "document", body+"; return dashboardLoadTrend;")(
    view, "dashboard",
    (url:string) => new Promise(resolve => jobs.push({params:new URL(url,"http://localhost").searchParams,resolve})),
    (message:string) => cells.set("message",message),
    () => "Первый замер скоро начнётся",
    (series:unknown,...rest:any[])=>({series,story:rest[8]}),
    (_:unknown,id:string)=>id.toUpperCase(),
    {getElementById:(id:string)=>({replaceChildren:(value:unknown)=>cells.set(id,value),set textContent(value:string){cells.set(id,value);}})},
  );
  const settled = () => new Promise(resolve=>setImmediate(resolve));
  load("wifi","bez-de","de");
  view.period=24;
  load("usb","bez-ai-us","us");
  assert.deepEqual(Object.fromEntries(jobs[1].params),{group:"bez-ai-us",hours:"24"});
  jobs[1].resolve({group:"bez-ai-us",from:1,to:100,ping:[],speed:[],reach:[],changes:[]});
  await settled();
  assert.deepEqual(Object.fromEntries(jobs[2].params),{network:"usb",group:"bez-ai-us",route:"us",hours:"24"});
  jobs[2].resolve({networkKey:"usb",group:"bez-ai-us",endpoint:"us",from:1,to:100,ping:[[80,24]],speed:[]});
  jobs[0].resolve({group:"bez-de",from:1,to:100,ping:[[80,999,"de"]],speed:[],reach:[[80,true,"de"]],changes:[]});
  await settled();
  assert.deepEqual(cells.get("dashboard-ping").series,[[80,24]]);
  assert.equal(cells.get("dashboard-changes"),"");
  view.period=6;
  load("usb","bez-ai-us","us");
  const change={at:50,from:"us",to:"de",why:"прежний сервер перестал отвечать"};
  jobs[3].resolve({group:"bez-ai-us",from:1,to:100,ping:[[80,25,"de"]],speed:[],reach:[[80,true,"de"]],changes:[change]});
  await settled();
  assert.equal(jobs.length,4);
  for (const id of ["dashboard-ping","dashboard-speed"]) assert.deepEqual(cells.get(id).story.changes,[change]);
  assert.equal(cells.get("dashboard-ping").story.name("de"),"DE");
  assert.match(cells.get("dashboard-changes"),/сменился сервер/);
  load("unknown","bez-de","de");
  assert.equal(jobs.length,4);
  assert.match(String(cells.get("message")), /Первый замер/);
});

test("dashboard opens separately from basic and advanced settings; old section links still resolve", () => {
  const html = web.match(/<body>[\s\S]*?<\/body>/)![0];
  const dashboard = html.split('<div id="dashboard" data-page>')[1]?.split('<div id="settings"')[0] || "";
  const basic = html.split('<div id="settings" data-page hidden>')[1]?.split('<div id="advanced"')[0] || "";
  const advanced = html.split('<div id="advanced" data-page hidden>')[1]?.split("</main>")[0] || "";
  assert.match(dashboard, /id="quick-setup"/);
  assert.doesNotMatch(dashboard, /<select|id="off"|id="endpoint-select"/);
  assert.doesNotMatch(dashboard, /quick-fallback|Перейти на SOCKS/);
  for (const id of ["dashboard-quality","dashboard-ping","dashboard-speed","dashboard-routes","dashboard-decision"]) {
    assert.ok(dashboard.includes('id="' + id + '"'), id + " must be visible on the default page");
  }
  assert.doesNotMatch(dashboard, /<details/);
  assert.ok(dashboard.indexOf('id="site-form"') > dashboard.indexOf('id="status"') && dashboard.indexOf('id="site-form"') < dashboard.indexOf('id="dashboard-quality"'),
    "changing how one site opens is a frequent action and stays above the charts");
  assert.ok(basic.includes('id="site-saved"') && !basic.includes('id="site-form"'));
  assert.match(dashboard, /name="dashboard-period" value="6"/);
  assert.match(dashboard, /name="dashboard-period" value="24"/);
  assert.ok(advanced.includes('id="history-trends"'));
  assert.equal([...html.split("<script>")[0].matchAll(/ id="([^"]+)"/g)].length, new Set([...html.split("<script>")[0].matchAll(/ id="([^"]+)"/g)].map(m=>m[1])).size);
  assert.doesNotMatch(basic, /id="profiles"|data-connection=|id="fact-socks"/);
  assert.match(advanced, /id="profiles"/);
  assert.match(advanced, /id="cli-update-now"/);
  for (const id of ["smart-dns-health-settings", "endpoints", "networks", "diagnostics", "smart", "hosts", "server", "connection-compare"]) {
    assert.ok(advanced.includes('id="' + id + '"'), id);
  }
  assert.match(html, /closest\("\[data-page\]"\)/);
  assert.match(html, /request\("\/api\/connection-compare", \{\}\)/);
});

test("the first page shows the client's own answer and never calls a running program a working VPN", () => {
  const start = web.indexOf("const plainProfiles = "), end = web.indexOf("const profileNames = {");
  assert.ok(start >= 0 && end > start);
  const show = (status: unknown, running: boolean) => {
    const nodes: Record<string, any> = {};
    const node = (id: string) => nodes[id] ??= {textContent: "", dataset: {}, classes: new Set<string>(),
      classList: {toggle(name: string, on: boolean) { on ? nodes[id].classes.add(name) : nodes[id].classes.delete(name); }}};
    new Function("document", "status", "running", web.slice(start, end) + "\nrenderMainStatus(status, running);")({getElementById: node}, status, running);
    return nodes;
  };
  const works = show({tone: "works", title: "VPN работает через Германию", detail: "Нужные сайты идут через VPN.", action: null, actionLabel: null}, true);
  assert.equal(works["status-text"].textContent, "VPN работает через Германию");
  assert.ok(works["status-dot"].classes.has("running"));
  assert.equal(works["quick-setup"].dataset.action, "check");
  const partly = show({tone: "partly", title: "Работает только для программ с прокси", detail: "Браузер идёт мимо.", action: "for-browser", actionLabel: "Включить для браузера"}, true);
  assert.ok(!partly["status-dot"].classes.has("running"));
  assert.equal(partly["quick-setup"].textContent, "Включить для браузера");
  assert.equal(partly["quick-setup"].dataset.action, "for-browser");
  assert.ok(!show(undefined, true)["status-dot"].classes.has("running"));
  assert.equal(show(undefined, false)["status-text"].textContent, "Не подключено");
});

test("the first page speaks about servers without the words of the program", () => {
  const dashboard = web.split('<div id="dashboard" data-page>')[1].split('<div id="settings"')[0];
  assert.doesNotMatch(dashboard, /P90|P25|прогон|маршрут|Local|Smart|Auto|Bez /);
  for (const action of ["connect", "for-browser", "repair", "improve", "automatic"])
    assert.match(web, new RegExp('[{ ]"?' + action + '"?: "'));
});
