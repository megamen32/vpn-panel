import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import test from "node:test";
import { macosBezWebUiPython } from "../src/macos-installer.js";

const web = macosBezWebUiPython(JSON.stringify("https://candidate.invalid"), JSON.stringify("placeholder"));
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

test("dashboard trend binds the series to its route, network and period and discards late responses", async () => {
  const body = web.slice(web.indexOf("function dashboardLoadTrend("), web.indexOf("function dashboardGroupTabs("));
  const view = {trendKey:"", period:6, request:0, loadedAt:0};
  const jobs: Array<{params:URLSearchParams, resolve:(value:unknown)=>void}> = [];
  const cells = new Map<string, unknown>();
  const load = new Function("dashboardHistory", "activePage", "request", "dashboardPlotState", "historyPlot", "document", body+"; return dashboardLoadTrend;")(
    view, "dashboard",
    (url:string) => new Promise(resolve => jobs.push({params:new URL(url,"http://localhost").searchParams,resolve})),
    (message:string) => cells.set("message",message),
    (series:unknown)=>series,
    {getElementById:(id:string)=>({replaceChildren:(value:unknown)=>cells.set(id,value)})},
  );
  load("wifi","bez-de","de");
  view.period=24;
  load("usb","bez-ai-us","us");
  assert.deepEqual(Object.fromEntries(jobs[1].params),{network:"usb",group:"bez-ai-us",route:"us",hours:"24"});
  jobs[1].resolve({networkKey:"usb",group:"bez-ai-us",endpoint:"us",from:1,to:100,ping:[[80,24]],speed:[]});
  jobs[0].resolve({networkKey:"wifi",group:"bez-de",endpoint:"de",from:1,to:100,ping:[[80,999]],speed:[[80,999]]});
  await new Promise(resolve=>setImmediate(resolve));
  assert.deepEqual(cells.get("dashboard-ping"),[[80,24]]);
  assert.deepEqual(cells.get("dashboard-speed"),[]);
  load("unknown","bez-de","de");
  assert.equal(jobs.length,2);
  assert.match(String(cells.get("message")), /Нет измерений/);
});

test("dashboard opens separately from basic and advanced settings; old section links still resolve", () => {
  const html = web.match(/<body>[\s\S]*?<\/body>/)![0];
  const dashboard = html.split('<div id="dashboard" data-page>')[1]?.split('<div id="settings"')[0] || "";
  const basic = html.split('<div id="settings" data-page hidden>')[1]?.split('<div id="advanced"')[0] || "";
  const advanced = html.split('<div id="advanced" data-page hidden>')[1]?.split("</main>")[0] || "";
  assert.match(dashboard, /id="quick-setup".*Сделать хорошо/);
  assert.doesNotMatch(dashboard, /<select|id="off"|id="endpoint-select"/);
  assert.doesNotMatch(dashboard, /quick-fallback|Перейти на SOCKS/);
  for (const id of ["dashboard-quality","dashboard-ping","dashboard-speed","dashboard-routes","dashboard-decision"]) {
    assert.ok(dashboard.includes('id="' + id + '"'), id + " must be visible on the default page");
  }
  assert.doesNotMatch(dashboard, /<details/);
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
