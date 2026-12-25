// Read-only /admin/tests presentation oracle. Only renders existing markup with
// synthetic targets. It never opens a browser, executes page JS, or calls API.
import assert from "node:assert/strict";
import { readFile, writeFile } from "node:fs/promises";
import { stripTypeScriptTypes } from "node:module";
import { testDashboardPage } from "../../../src/test-dashboard.ts";

const src = (name) => readFile(new URL("../../../src/" + name, import.meta.url), "utf8");
const [pageSource, htmlSource] = await Promise.all([src("pages.ts"), src("html.ts")]);
function exact(source, start, end) {
  const a = source.indexOf(start);
  const b = source.indexOf(end, a + start.length);
  assert.ok(a >= 0 && b > a, start);
  return source.slice(a,b).trim();
}
const wrapper = exact(pageSource,"const MANDATORY_TEST_CHECK_IDS","\n  return html;\n\n  return page(")
  .replace("export function testsPage(", "function testsPage(");
const oracle = [
  exact(htmlSource,"export function escapeHtml(","export function sidebarHtml("),
  exact(pageSource,"function formatTimeAgo(","function endpointCheckboxes("),
  "export function make(testDashboardPage) {",
  wrapper, "return html;", "}", "return testsPage;", "}",
].join("\n");
let js;
try {
  js = stripTypeScriptTypes(oracle);
} catch (error) {
  if (error?.code !== "ERR_NO_TYPESCRIPT") throw error;
  const { default: ts } = await import("typescript");
  js = ts.transpileModule(oracle, {
    compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ESNext },
  }).outputText;
}
const { make } = await import("data:text/javascript;base64," + Buffer.from(js).toString("base64"));
const status = exact(pageSource,'const statusBar = \x60','\x60;\n\n  html = insertBeforeAnchor').slice('const statusBar = \x60'.length);
let template = status;
for (const [needle, token] of [
  ['\x24{verdict.className}','__BEZ_TEST_VERDICT_CLASS__'],
  ['\x24{verdict.className}','__BEZ_TEST_VERDICT_CLASS__'],
  ['\x24{verdict.label}','__BEZ_TEST_VERDICT_LABEL__'],
  ['\x24{latestCheck ? formatTimeAgo(latestCheck) : "never"}','__BEZ_TEST_LAST_RUN__'],
  ['\x24{passedChecks}','__BEZ_TEST_PASSED__'],
  ['\x24{failedChecks > 0 ? " fail" : ""}','__BEZ_TEST_FAIL_CLASS__'],
  ['\x24{failedChecks}','__BEZ_TEST_FAILED__'],
  ['\x24{okEndpoints}','__BEZ_TEST_OK_ENDPOINTS__'],
  ['\x24{failedCounter}','__BEZ_TEST_FAILED_ENDPOINTS__'],
  ['\x24{unknownEndpoints}','__BEZ_TEST_UNKNOWN_ENDPOINTS__'],
]) {
  assert.ok(template.includes(needle), needle);
  template = template.replace(needle, token);
}
assert.ok(!template.includes('\x24{'));

const now = Date.parse("2026-12-20T13:00:00Z");
const endpoint = (id, enabled = true) => ({
  id, label:"Fixture " + id, address: "route.invalid", port: 443, kind:"vless-reality", enabled,
  sort_order: 0, config: {public_catalog:true},
});
const hit = (endpoint_id, pass_count, fail_count, checkedMinutesAgo, failed_labels = []) => ({
  endpoint_id, pass_count, fail_count,
  checked_at_ms: checkedMinutesAgo === null ? null : now-checkedMinutesAgo*60_000,
  failed_labels,
});
const cases = [
  { endpoints: [], health: [] },
  {
    endpoints: [endpoint("fixture-ok"), endpoint("fixture-a"), endpoint("fixture-failed"), endpoint("fixture-b"), endpoint("fixture-disabled",false)],
    health: [hit("fixture-ok",3,1,16),hit("fixture-failed",0,2,2,["One <&>","Two"]),hit("fixture-disabled",0,0,null)],
  },
  {
    endpoints: [endpoint("fixture-first"),endpoint("fixture-z"),endpoint("fixture-last")],
    health: [hit("fixture-first",1,0,90),hit("fixture-last",2,0,20)],
  },
];
const original = Date.now;
let snapshots;
try {
  Date.now = () => now;
  snapshots = cases.map((input) => {
    const source = {
      ...input,
      health: input.health.map((h) => ({
        ...h, latency_ms: null, speed_mbps: null, exit_ip: null, checked_at:h.checked_at_ms === null ? null : new Date(h.checked_at_ms).toISOString(),
        sites: h.failed_labels.map((label) => ({ label, ok:false, code:"fixture-check" })),
      })),
      scores: [],
      httpChecks: [{id:"telegram",label:"Synthetic check",url:"https://target.invalid/check",group:"gate",enabled:false}],
      testTargets: [{id:"fixture-runner",label:"Synthetic runner",runner:"ssh",engine:"xray",mode:"docker",enabled:true}],
    };
    let prepared, order;
    const render = make((data) => {
      order = data.endpoints.map((ep) => ep.id);
      prepared = testDashboardPage(data);
      return prepared;
    });
    const expected = render(source);
    assert.ok(order && prepared.includes('id="test-workspace"'));
    assert.ok(expected.includes('id="test-status-bar"'));
    assert.match(expected, /<input[^>]*id="test-check-telegram"[^>]*\schecked/);
    if (input.endpoints.length) assert.ok(expected.includes('test-tile-detail'));
    return { input:{...input,now_ms:now}, order, prepared, expected };
  });
} finally {
  Date.now = original;
}
assert.deepEqual(snapshots[1].order, ["fixture-failed","fixture-disabled","fixture-a","fixture-b","fixture-ok"]);
assert.ok(snapshots[1].expected.includes("Failed: One &lt;&amp;&gt;, Two"));
assert.ok(snapshots[1].expected.includes("2m ago"));
// Keep each exact HTML line once; this retains complete bytes in the fixture
// without checking in six duplicate copies of the shared CSS and scripts.
const lines = [];
const indexed = new Map();
const pack = (html) => (html.match(/[^\n]*\n|[^\n]+$/g) ?? []).map((line) => {
  if (!indexed.has(line)) {
    indexed.set(line, lines.length);
    lines.push(line);
  }
  return indexed.get(line);
});
const packed = snapshots.map(({ prepared,expected,...fixture }) => {
  const packedPrepared=pack(prepared), packedExpected=pack(expected);
  assert.equal(packedPrepared.map(id=>lines[id]).join(""),prepared);
  assert.equal(packedExpected.map(id=>lines[id]).join(""),expected);
  return {...fixture,prepared:packedPrepared,expected:packedExpected};
});
const assets = [
  ["../src/presentation_assets/admin-tests-status.html", template],
  ["./admin-tests-presentation-contract.json", JSON.stringify({lines,cases:packed})+"\n"],
];
for (const [location,value] of assets) {
  const path = new URL(location,import.meta.url);
  if (process.argv[2] === "--refresh-fixtures") await writeFile(path,value);
  else assert.equal(await readFile(path,"utf8"),value,location);
}
if (process.argv[2] !== "--refresh-fixtures") console.log("Exact TypeScript admin tests wrapper over legacy dashboard matches three synthetic snapshots; browser code not executed.");
