import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { runInNewContext } from "node:vm";
import type { RoutingRule } from "../src/routing-rules.js";

const runner = process.env.BEZ_PANEL_SMART_DNS_TEST_BIN;
const revision = "a".repeat(64);
const policy = {
  defaultRoute: "direct" as const, localDefaultRoute: "direct" as const, directSuffixes: [], directDomains: [],
  proxySuffixes: [], proxyDomains: [], localProxySuffixes: [], localProxyDomains: [],
  updatedAt: "2026-01-01T00:00:00Z", revision,
};

test("native rules editor keeps the complete original policy save flow and browser DOM controller", { skip: !runner }, async (t) => {
  const prior = process.env.VPN_PANEL_INFRA_CONFIG;
  t.after(() => {
    if (prior === undefined) delete process.env.VPN_PANEL_INFRA_CONFIG;
    else process.env.VPN_PANEL_INFRA_CONFIG = prior;
  });
  process.env.VPN_PANEL_INFRA_CONFIG = fileURLToPath(new URL("../config/infrastructure.example.json", import.meta.url));
  const { smartDnsPage } = await import("../src/pages.js");
  const { PROTECTED_PROXY_SUFFIXES } = await import("../src/smart-dns-policy.js");
  const { BEZ_CONTROL_DIRECT_CIDRS } = await import("../src/routing-rules.js");
  assert.ok(PROTECTED_PROXY_SUFFIXES.length);
  const variants: RoutingRule[][] = [
    [],
    [
      { id: "one", text: "site.test", match: "exact", through: ["vpn2", "vusa"], conditions: ["vpn", "internalDns"] },
      { id: "two", text: "site.test", match: "suffix", through: ["direct"], conditions: ["externalDns"] },
      { id: "set", text: "geoip:fixture", match: "set", through: ["vusa"], conditions: ["vpn"] },
      { id: "protected:custom", text: "p.test", match: "suffix", through: ["vpn2"], conditions: ["vpn"] },
      { id: "<input>", text: "a." + PROTECTED_PROXY_SUFFIXES[0], match: "suffix", through: ["vpn2"],
        conditions: ["vpn", "externalDns", "internalDns"] },
    ],
  ];
  for (const rules of variants) {
    const expected = smartDnsPage({ policy: { ...policy, rules } })
      .match(/<form method="post" action="\/api\/admin\/smart-dns\/policy" id="routing-rules-form"[\s\S]*?<\/form>\s*<script>[\s\S]*?<\/script>/)?.[0];
    assert.ok(expected);
    const prepared = { rules, revision, protectedSuffixes: PROTECTED_PROXY_SUFFIXES, controlCidrs: BEZ_CONTROL_DIRECT_CIDRS };
    const native = spawnSync(runner!, ["smart-dns-sections", "--json"], { input: JSON.stringify({ rulesEditor: prepared }),
      encoding: "utf8", timeout: 5000 });
    assert.equal(native.status, 0, native.stderr);
    const sections = JSON.parse(native.stdout);
    assert.equal(sections.rulesEditor, expected);
    assert.match(sections.rulesEditor, /name="revision" value="a{64}"/);
    assert.match(sections.rulesEditor, /name="rules" data-role="payload"/);
    assert.match(sections.rulesEditor, /fetch\('\/api\/admin\/smart-dns\/check\?url='/);
  }
  const bad = spawnSync(runner!, ["smart-dns-sections", "--json"], { input: JSON.stringify({ rulesEditor: { rules: [] } }),
    encoding: "utf8", timeout: 5000 });
  assert.notEqual(bad.status, 0);
  assert.equal(bad.stdout, "");
});

// Execute the existing delivered browser controller offline; no fetch or POST.
test("editing changes the native form payload without changing a locked row", { skip: !runner }, () => {
  const ordinary = { id: "ordinary", text: "before.test", match: "exact", through: ["direct"], conditions: ["vpn"] };
  const locked = { id: "protected:fixture", text: "locked.test", match: "suffix", through: ["vpn2"], conditions: ["vpn"] };
  const native = spawnSync(runner!, ["smart-dns-sections", "--json"], { input: JSON.stringify({
    rulesEditor: { rules: [ordinary, locked], revision, protectedSuffixes: [], controlCidrs: [] },
  }), encoding: "utf8", timeout: 5000 });
  assert.equal(native.status, 0, native.stderr);
  const html = JSON.parse(native.stdout).rulesEditor as string;
  const script = html.match(/<script>([\s\S]*?)<\/script>/)?.[1];
  assert.ok(script);
  assert.match(html, /data-id="protected:fixture"[^>]+data-locked="1"/);
  assert.match(html, /name="revision" value="a{64}"/);
  const classList = () => ({ toggle() {}, add() {}, remove() {} });
  function domRow(rule: typeof ordinary, isLocked: boolean) {
    const { id, ...original } = rule;
    const attr: Record<string, string> = { "data-id": id, "data-domain": rule.text,
      "data-route": rule.through.join(","), "data-locked": isLocked ? "1" : "0",
      "data-conditions": rule.conditions.join(","), "data-original": JSON.stringify(original) };
    const text = { value: rule.text };
    const fields = new Map([
      ['[data-field="text"]', text], ['[data-field="match"]', { value: rule.match }],
      ['[data-field="through"]', { value: rule.through.join(",") }],
    ]);
    const row = { classList: classList(), hidden: false,
      querySelector: (selector: string) => fields.get(selector) ?? null,
      getAttribute: (name: string) => attr[name] ?? null,
      setAttribute: (name: string, value: string) => { attr[name] = value; },
      querySelectorAll: () => [{ checked: true, getAttribute: () => "vpn" }],
    };
    return { row, text };
  }
  const editable = domRow(ordinary, false);
  const protectedRow = domRow(locked, true);
  const rows = [editable.row, protectedRow.row];
  const payload = { value: "" };
  const save = { disabled: false };
  const listeners = new Map<string, (event: unknown) => void>();
  const components = new Map<string, unknown>([
    ['[data-role="list"]', { innerHTML: "", querySelectorAll: () => rows, addEventListener() {} }],
    ['[data-role="state-text"]', {}], ['[data-role="state-dot"]', {}],
    ['[data-role="save"]', save], ['[data-role="payload"]', payload],
  ]);
  const form = {
    querySelector: (selector: string) => components.get(selector) ?? null,
    classList: classList(),
    addEventListener: (name: string, callback: (event: unknown) => void) => { listeners.set(name, callback); },
  };
  runInNewContext(script, { document: { getElementById: () => form }, window: { addEventListener() {} } }, { timeout: 500 });
  assert.equal(save.disabled, true);
  editable.text.value = "after.test";
  listeners.get("input")!({ target: { closest: () => editable.row } });
  assert.equal(save.disabled, false);
  // A normal form submission carries the current hidden field and unchanged revision.
  assert.deepEqual(JSON.parse(payload.value), [{ ...ordinary, text: "after.test" }, locked]);
});
