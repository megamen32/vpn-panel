import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import type { smartDnsPage } from "../src/pages.js";
import type { SmartDnsPolicy } from "../src/smart-dns-policy.js";

const runner = process.env.BEZ_PANEL_SMART_DNS_TEST_BIN;
const policy: SmartDnsPolicy = {
  defaultRoute: "proxy", localDefaultRoute: "direct", directSuffixes: ["test"],
  directDomains: [], proxySuffixes: [], proxyDomains: [], localProxySuffixes: [],
  localProxyDomains: [], updatedAt: "2026-01-01T00:00:00Z",
};

function legacy(render: typeof smartDnsPage, draft?: Parameters<typeof smartDnsPage>[0]["serviceCatalog"]): string {
  const page = render({ policy, serviceCatalog: draft });
  return page.match(/<details class="card" id="service-catalog">[\s\S]*?<\/details>/)?.[0] ?? "";
}

function candidate(input: unknown) {
  return spawnSync(runner!, ["smart-dns-draft", "--json"], { input: JSON.stringify(input),
    encoding: "utf8", timeout: 5000 });
}

test("native Smart DNS draft wrapper matches actual legacy page composition", { skip: !runner }, async (t) => {
  const previous = process.env.VPN_PANEL_INFRA_CONFIG;
  t.after(() => {
    if (previous === undefined) delete process.env.VPN_PANEL_INFRA_CONFIG;
    else process.env.VPN_PANEL_INFRA_CONFIG = previous;
  });
  process.env.VPN_PANEL_INFRA_CONFIG = fileURLToPath(new URL("../config/infrastructure.example.json", import.meta.url));
  const { smartDnsPage: render } = await import("../src/pages.js");
  const catalog = { schemaVersion: 2 as const, updatedAt: "revision-1", description: "fixture",
    services: [{ id: "fixture", label: "Сервис & <test>", workIn: "both" as const,
      domains: [{ match: "exact" as const, value: "site.test" }],
      routeTo: { kind: "vps-pool" as const, allowedVpsIds: ["target"], onNoHealthyTarget: "servfail" as const } }] };
  const draft = { catalog, targets: [{ id: "target", lanEgress: true, lanBalancerTag: "edge", publicDnsEdge: true }] };
  for (const ready of [draft, { ...draft, catalog: { ...catalog, updatedAt: "revision-2" },
    targets: [{ id: "target", lanEgress: false, publicDnsEdge: true }] },
    { ...draft, catalog: { ...catalog, services: [] } }]) {
    const native = candidate({ state: "loaded", ...ready, saveAction: "/must-not-use" });
    assert.equal(native.status, 0, native.stderr);
    const expected = legacy(render, ready);
    assert.ok(expected.includes('id="service-catalog-editor"'));
    assert.equal(native.stdout, expected);
    assert.doesNotMatch(native.stdout, /must-not-use/);
  }
  const missing = candidate({ state: "absent" });
  assert.equal(missing.status, 0, missing.stderr);
  assert.equal(missing.stdout, legacy(render));
  const unavailable = candidate({ state: "unavailable" });
  assert.notEqual(unavailable.status, 0);
  assert.equal(unavailable.stdout, "");
  assert.match(unavailable.stderr, /DraftUnavailable/);
  const malformed = candidate({ state: "loaded", catalog: {}, targets: [] });
  assert.notEqual(malformed.status, 0);
  assert.equal(malformed.stdout, "");
});
