import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { runInNewContext } from "node:vm";
import type { SmartDnsPolicy, SmartDnsRouteCheck } from "../src/smart-dns-policy.js";

const runner = process.env.BEZ_PANEL_SMART_DNS_TEST_BIN;
const policy: SmartDnsPolicy = {
  defaultRoute: "proxy", localDefaultRoute: "direct", directSuffixes: ["test"],
  directDomains: [], proxySuffixes: [], proxyDomains: [], localProxySuffixes: [],
  localProxyDomains: [], updatedAt: "2026-01-01T00:00:00Z", revision: "a".repeat(64),
};

function candidate(check: Partial<SmartDnsRouteCheck> | null, revision = policy.revision) {
  return spawnSync(runner!, ["smart-dns-sections", "--json"], { input: JSON.stringify({ check, revision }),
    encoding: "utf8", timeout: 5000 });
}

test("complete native URL check controls, verdict and action script match the actual Smart DNS page", { skip: !runner }, async (t) => {
  const previous = process.env.VPN_PANEL_INFRA_CONFIG;
  t.after(() => {
    if (previous === undefined) delete process.env.VPN_PANEL_INFRA_CONFIG;
    else process.env.VPN_PANEL_INFRA_CONFIG = previous;
  });
  process.env.VPN_PANEL_INFRA_CONFIG = fileURLToPath(new URL("../config/infrastructure.example.json", import.meta.url));
  const { smartDnsPage } = await import("../src/pages.js");
  const base = { input: 'https://fixture.test/?a="<2&b=3', host: "fixture.test", reason: "Synthetic <policy> evidence",
    matched: null, publicEdgeProfile: null, vpnMatched: null };
  const cases: (Partial<SmartDnsRouteCheck> | null)[] = [
    null,
    { ...base, route: "direct", localRoute: "direct", publicRoute: "direct" },
    { ...base, route: "proxy", localRoute: "proxy", publicRoute: "proxy", vpnRoute: "vpn2" },
    { ...base, route: "local-proxy", localRoute: "proxy", publicRoute: "direct", vpnRoute: "direct" },
    { ...base, route: "proxy", localRoute: "direct", publicRoute: "proxy", vpnRoute: "unknown" },
    { ...base, route: "vusa-proxy", localRoute: "proxy", publicRoute: "proxy", vpnRoute: "vusa",
      matched: "fixture<&", vpnMatched: "selected-vusa",
      dimensions: { internalDns: "proxy", externalDns: "proxy", lan: "direct", vpn: "vusa" } },
  ];
  for (const check of cases) {
    const html = smartDnsPage({ policy, check: check as SmartDnsRouteCheck | undefined });
    const checkHtml = html.match(/<div class="card" id="smart-dns-check">[\s\S]*?\n    <\/div>/)?.[0];
    const script = html.match(/<script>\n    function quickVpnRoute\(mode\)[\s\S]*?<\/script>/)?.[0];
    assert.ok(checkHtml && script);
    const native = candidate(check);
    assert.equal(native.status, 0, native.stderr);
    const sections = JSON.parse(native.stdout);
    assert.equal(sections.routeCheck, checkHtml);
    assert.equal(sections.quickRouteScript, script);
    assert.equal(sections.draft, "");
    assert.equal(sections.delivery, "");
  }
  const draft = { catalog: { schemaVersion: 2 as const, updatedAt: "test", description: "", services: [] }, targets: [] };
  const delivery = { state: "pending" as const, desiredRevision: policy.revision!, requestedAt: "fixture", updatedAt: "fixture" };
  const expected = smartDnsPage({ policy, serviceCatalog: draft, deliveryStatus: delivery });
  const combined = spawnSync(runner!, ["smart-dns-sections", "--json"], { input: JSON.stringify({ draft, delivery, revision: policy.revision }), encoding: "utf8", timeout: 5000 });
  assert.equal(combined.status, 0, combined.stderr);
  const ready = JSON.parse(combined.stdout);
  for (const html of [ready.draft, ready.delivery, ready.routeCheck, ready.quickRouteScript]) {
    assert.equal(typeof html, "string");
    assert.ok(html && expected.includes(html as string));
  }
  const malformed = candidate({ ...base, route: "direct", localRoute: "direct" });
  assert.notEqual(malformed.status, 0);
  assert.equal(malformed.stdout, "");
});

test("original quick action submits only prepared input, chosen mode and revision", { skip: !runner }, () => {
  const native = candidate(null);
  assert.equal(native.status, 0, native.stderr);
  const script = JSON.parse(native.stdout).quickRouteScript.replace(/^<script>|<\/script>$/g, "");
  for (const [mode, input] of [["vpn", " site.test "], ["smart-dns", " site.test "], ["direct", ""], ["direct", " site.test "]] as const) {
    let focused = false, submitted = false;
    const fields: { name: string; value: string }[] = [];
    const form = { method: "", action: "", appendChild: (field: typeof fields[number]) => fields.push(field),
      submit: () => { submitted = true; } };
    runInNewContext(script + "\nquickVpnRoute(mode);", {
      mode,
      document: { getElementById: () => ({ value: input, focus: () => { focused = true; } }),
        createElement: (tag: string) => tag === "form" ? form : {},
        body: { appendChild: () => {} } },
    }, { timeout: 500 });
    if (input) {
      assert.equal(form.method, "post");
      assert.equal(form.action, "/api/admin/smart-dns/quick-vpn-route");
      assert.deepEqual(fields.map(({ name, value }) => [name, value]),
        [["input", "site.test"], ["mode", mode], ["revision", policy.revision]]);
      assert.equal(submitted, true);
    } else {
      assert.equal(focused, true);
      assert.equal(submitted, false);
    }
  }
});
