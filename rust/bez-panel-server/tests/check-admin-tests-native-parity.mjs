// Compare a native read-only projection, not the live action-bearing dashboard.
// Existing TS only renders synthetic inputs; no HTML is executed or served.
import assert from "node:assert/strict";
import { readFile,writeFile } from "node:fs/promises";
import { stripTypeScriptTypes } from "node:module";
import { adminLayout, page } from "../../../src/html.ts";
import { testDashboardPage } from "../../../src/test-dashboard.ts";
import { isUserFacingEndpoint } from "../../../src/secure-config.ts";

process.env.TZ = "UTC";
const source = await readFile(new URL("../../../src/test-dashboard.ts",import.meta.url),"utf8");
const past = JSON.parse(await readFile(new URL("./admin-tests-presentation-contract.json",import.meta.url),"utf8"));
const decode = (packed) => packed.map(id=>past.lines[id]).join("");
function cut(html, start, end) {
  const a=html.indexOf(start), b=html.indexOf(end,a+start.length);
  assert.ok(a>=0 && b>a,start);
  return html.slice(a,b);
}
function through(html,start,end) { return cut(html,start,end)+end; }
const timeFunction = cut(source,"function formatDateTime(","function formatRelativeTime(");
const { formatDateTime } = await import("data:text/javascript;base64,"+
  Buffer.from(stripTypeScriptTypes("export "+timeFunction)).toString("base64"));
const hero = (html) => {
  const section=through(html,'<section class="test-hero">','</section>');
  const controls=through(section,'        <div class="test-actions">','        </div>\n');
  return section.replace(controls,"");
};
const summary = (html) => through(html,'<div class="test-summary-grid"','\n  </div>');
const card = (html) => through(html,'<section class="card test-card" id="current-endpoints">','</section>');
const status = (html) => through(html,'<section class="card test-status-bar"','</section>');
const stripRowControls = (matrix) => matrix.replace(
  /<tr class="endpoint-clickable" (data-endpoint-id="[^"]*") [^\n]*>\n/g,
  "<tr $1>\n",
);
const history = (html) => cut(html,'<section class="card test-card" id="recent-tests">','          <div class="history-shortcuts">')
  + '        </div>\n        <p class="test-empty">Run history is not loaded in this read-only view.</p>\n      </section>';
const styles = (html) => {
  const workspace=html.slice(html.indexOf('<div class="test-dashboard" id="test-workspace">'));
  const css=through(workspace,"<style>","</style>");
  assert.ok(!/@import|url\(/i.test(css));
  return css;
};
const create = (h,s,g,m,historyBox,css) => [
  '<div class="test-dashboard" id="test-workspace">',h,s,g,m,historyBox,css,"</div>",
].join("\n\n");
const inputFor = (data) => {
  const endpoints=data.order.map((id)=>data.input.endpoints.find(ep=>ep.id===id));
  const recent = data.input.health.map((h) => ({
    ...h, checked_at:h.checked_at_ms===null ? null : new Date(h.checked_at_ms).toISOString(),
    latency_ms:null, speed_mbps:null,
    sites:h.failed_labels.map(label=>({label,ok:false,code:"fixture-check"})),
  }));
  return {
    endpoints,health:recent,scores:[],
    httpChecks:[{id:"telegram",label:"Synthetic check",url:"https://target.invalid/check",group:"gate",enabled:false}],
    testTargets:[{id:"fixture-runner",label:"Synthetic runner",runner:"ssh",engine:"xray",mode:"docker",enabled:true}],
  };
};

const oldNow=Date.now;
let samples;
try {
  samples=past.cases.map((data) => {
    Date.now=()=>data.input.now_ms;
    const base=inputFor(data);
    const html=testDashboardPage(base);
    const existingStatus=status(decode(data.expected));
    const health=new Map(base.health.map(h=>[h.endpoint_id,h]));
    const newest=base.health.map(h=>h.checked_at).filter(Boolean).sort().at(-1);
    const matrix=data.input.endpoints.map(ep=>{
      const h=health.get(ep.id);
      return {
        id:ep.id,label:ep.label,kind:ep.kind,user_facing:isUserFacingEndpoint(ep.id),
        latency_ms:h?.latency_ms??null,speed_mbps:h?.speed_mbps??null,
        sites:h?.sites.map(site=>site.ok)??[],
        checked_at_display:h?.checked_at ? formatDateTime(h.checked_at) : null,
      };
    });
    const body=create(hero(html),existingStatus,summary(html),stripRowControls(card(html)),history(html),styles(html));
    assert.ok(!body.includes("<script>") && !body.includes("onclick=") && !body.includes("onkeydown="));
    return {input:data.input,matrix,latest_check_display:newest ? formatDateTime(newest) : null,
      html, expected:page("VPN Test Center",adminLayout("/admin/tests",body,"test-dashboard-main"))};
  });
} finally { Date.now=oldNow; }

const marked = (text, pairs) => pairs.reduce((out,[old,marker])=>{
  assert.ok(out.includes(old),old); return out.replace(old,marker);
},text);
const summaryTemplate=marked(cut(source,'<div class="test-summary-grid"','\x60;\n}\n\nfunction renderTestDashboard'),[
  ['\x24{input.endpoints.length}',"__BEZ_NATIVE_TOTAL__"],
  ['\x24{working}',"__BEZ_NATIVE_WORKING__"],
  ['\x24{attention > 0 ? "warning-text" : "success-text"}',"__BEZ_NATIVE_ATTENTION_CLASS__"],
  ['\x24{attention}',"__BEZ_NATIVE_ATTENTION__"],
  ['\x24{formatDateTime(latestCheck)}',"__BEZ_NATIVE_LATEST__"],
  ['\x24{formatRelativeTime(latestCheck)}',"__BEZ_NATIVE_LATEST_RELATIVE__"],
]);
const rowSource=through(source,'<tr class="endpoint-clickable"','</tr>');
const rowTemplate=marked(stripRowControls(rowSource),[
  ['\x24{escapeHtml(endpoint.id)}',"__BEZ_NATIVE_ENDPOINT_ID__"],
  ['\x24{endpointFlag(endpoint.id)}',"__BEZ_NATIVE_ENDPOINT_FLAG__"],
  ['\x24{escapeHtml(endpoint.label)}',"__BEZ_NATIVE_ENDPOINT_LABEL__"],
  ['\x24{escapeHtml(endpoint.id)}',"__BEZ_NATIVE_ENDPOINT_ID__"],
  ['\x24{purpose}',"__BEZ_NATIVE_PURPOSE__"],['\x24{escapeHtml(endpoint.kind)}',"__BEZ_NATIVE_KIND__"],
  ['\x24{enabled}',"__BEZ_NATIVE_ENABLED__"],['\x24{status.className}',"__BEZ_NATIVE_STATE__"],
  ['\x24{status.label}',"__BEZ_NATIVE_STATE_LABEL__"],['\x24{latency}',"__BEZ_NATIVE_LATENCY__"],
  ['\x24{speed}',"__BEZ_NATIVE_SPEED__"],['\x24{endpointSitesSummary(item)}',"__BEZ_NATIVE_SITES__"],
  ['\x24{item ? \x60\x24{item.pass_count} passed · \x24{item.fail_count} failed\x60 : "Run a health check"}',"__BEZ_NATIVE_SITE_COUNTS__"],
  ['\x24{formatRelativeTime(item?.checked_at ?? null)}',"__BEZ_NATIVE_CHECKED_RELATIVE__"],
  ['\x24{formatDateTime(item?.checked_at ?? null)}',"__BEZ_NATIVE_CHECKED_ABSOLUTE__"],
]);
const matrixSource=through(source,'<div class="table-scroll"><table class="endpoint-table"','</table></div>');
const matrixTemplate=marked(matrixSource,[['\x24{rows}',"__BEZ_NATIVE_ROWS__"]]);
for(const template of [summaryTemplate,rowTemplate,matrixTemplate]) assert.ok(!template.includes('\x24{'));
const empty='<div class="test-empty">There are no endpoints in the catalog yet.</div>';
const frame=create(
  hero(samples[0].html),"__BEZ_NATIVE_STATUS__","__BEZ_NATIVE_SUMMARY__",
  marked(card(samples[0].html),[[empty,"__BEZ_NATIVE_MATRIX__"]]),
  history(samples[0].html),styles(samples[0].html),
);
const lines=[], ids=new Map();
const pack=(html)=>(html.match(/[^\n]*\n|[^\n]+$/g)??[]).map(line=>{
  if(!ids.has(line)){ ids.set(line,lines.length); lines.push(line); }
  return ids.get(line);
});
const cases=samples.map(({html,expected,...item})=>{
  const packed=pack(expected);
  assert.equal(packed.map(i=>lines[i]).join(""),expected);
  return {...item,expected:packed};
});
const assets=[
  ["../src/presentation_assets/admin-tests-native-frame.html",frame],
  ["../src/presentation_assets/admin-tests-native-summary.html",summaryTemplate],
  ["../src/presentation_assets/admin-tests-native-matrix.html",matrixTemplate],
  ["../src/presentation_assets/admin-tests-native-row.html",rowTemplate],
  ["./admin-tests-native-contract.json",JSON.stringify({lines,cases})+"\n"],
];
for (const [location,value] of assets) {
  const path=new URL(location,import.meta.url);
  if(process.argv[2]==="--refresh-fixtures") await writeFile(path,value);
  else if (location.endsWith(".json")) assert.deepEqual(JSON.parse(await readFile(path,"utf8")),JSON.parse(value),location);
  else assert.equal(await readFile(path,"utf8"),value,location);
}
if(process.argv[2]!=="--refresh-fixtures") console.log("Exact legacy read-only projection: 3 dashboard fixtures; actions and dynamic history intentionally absent.");
