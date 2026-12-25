import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import type { SmartDnsPolicy } from "../src/smart-dns-policy.js";

const runner = process.env.BEZ_PANEL_SMART_DNS_TEST_BIN;
const policy: SmartDnsPolicy = {
  defaultRoute: "direct", localDefaultRoute: "direct", directSuffixes: [], directDomains: [],
  proxySuffixes: [], proxyDomains: [], localProxySuffixes: [], localProxyDomains: [],
  updatedAt: "2026-01-01T00:00:00Z",
};

test("native composed Smart Edge status preserves targets, notices and original scoped forms", { skip: !runner }, async (t) => {
  const prior = process.env.VPN_PANEL_INFRA_CONFIG;
  t.after(() => {
    if (prior === undefined) delete process.env.VPN_PANEL_INFRA_CONFIG;
    else process.env.VPN_PANEL_INFRA_CONFIG = prior;
  });
  process.env.VPN_PANEL_INFRA_CONFIG = fileURLToPath(new URL("../config/infrastructure.example.json", import.meta.url));
  const { smartDnsPage } = await import("../src/pages.js");
  const active = { id: "edge-primary", label: "Primary <fixture>", sshHost: "host.test", sshUser: "test",
    publicIp: "192.0.2.1", streamConfigPath: "/fixture/<config>&",
    specialRoutes: [{ sni: "selected.test", backend: "other.test:443" }], ownSni: ["own.test"],
    ownBackend: "own-backend.test:443", edgeBackend: "default.test:443" };
  const standby = { ...active, id: "edge-standby\"<&", label: "Standby", publicIp: "192.0.2.2",
    specialRoutes: [], ownSni: [] };
  const cases = [
    null,
    { targets: [], targetsPath: "/fixture/<targets>", state: { activeEdgeId: "none" } },
    { targets: [active, standby], targetsPath: "/fixture/<targets>", state: { activeEdgeId: active.id } },
    { targets: [standby, active], targetsPath: "/fixture/targets", state: { activeEdgeId: standby.id,
      lastAction: "validate", lastActionStatus: "failed", lastActionOutput: "oh <no>\nretry & inspect" } },
  ];
  for (const smartEdge of cases) {
    const expectedPage = smartDnsPage({ policy,
      smartEdge: smartEdge as unknown as Parameters<typeof smartDnsPage>[0]["smartEdge"],
    });
    const check = '<div class="card" id="smart-dns-check">';
    const edge = '<div class="card">\n      <div class="card-header"><h3>Smart Edge VPS deploy';
    const start = expectedPage.indexOf(edge);
    const expected = start < 0 ? "" : expectedPage.slice(start, expectedPage.indexOf(check, start)).trimEnd();
    const p = spawnSync(runner!, ["smart-dns-sections", "--json"], { input: JSON.stringify({ smartEdge }),
      encoding: "utf8", timeout: 5000 });
    assert.equal(p.status, 0, p.stderr);
    const result = JSON.parse(p.stdout).smartEdge;
    assert.equal(typeof result, "string");
    assert.ok(result === expected, "native Smart Edge HTML differs from the actual admin page");
    if (smartEdge?.targets.length === 2) {
      assert.equal((result.match(/action="\/api\/admin\/smart-edge\/select-primary"/g) ?? []).length, 1);
      assert.equal((result.match(/action="\/api\/admin\/smart-edge\/deploy"/g) ?? []).length, 2);
      assert.equal((result.match(/action="\/api\/admin\/smart-edge\/validate"/g) ?? []).length, 2);
      assert.equal((result.match(/Already primary/g) ?? []).length, 1);
      assert.match(result, /name="targetId" value="edge-standby&quot;&lt;&amp;"/);
    }
  }
  const bad = spawnSync(runner!, ["smart-dns-sections", "--json"], { input: JSON.stringify({ smartEdge: { targets: [] } }),
    encoding: "utf8", timeout: 5000 });
  assert.notEqual(bad.status, 0);
  assert.equal(bad.stdout, "");
});
