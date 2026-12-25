import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import type { SmartDnsPolicy } from "../src/smart-dns-policy.js";

const runner = process.env.BEZ_PANEL_SMART_DNS_TEST_BIN;
const revision = "a".repeat(64);
const policy: SmartDnsPolicy = {
  defaultRoute: "direct", localDefaultRoute: "direct", directSuffixes: [], directDomains: [],
  proxySuffixes: [], proxyDomains: [], localProxySuffixes: [], localProxyDomains: [],
  updatedAt: "2026-01-01T00:00:00Z", revision,
};

function compareHtml(actual: string, expected: string) {
  if (actual === expected) return;
  let offset = 0;
  while (offset < actual.length && offset < expected.length && actual[offset] === expected[offset]) offset += 1;
  assert.fail("Full Smart DNS HTML diverged at " + offset + ": " +
    JSON.stringify(actual.slice(offset, offset + 160)) + " vs " + JSON.stringify(expected.slice(offset, offset + 160)));
}

test("complete native Smart DNS page matches actual SSR output including chrome and scoped actions", { skip: !runner }, async (t) => {
  const prior = process.env.VPN_PANEL_INFRA_CONFIG;
  const priorNow = Date.now;
  const nowMs = Date.parse("2026-01-01T12:00:00.000Z");
  t.after(() => {
    Date.now = priorNow;
    if (prior === undefined) delete process.env.VPN_PANEL_INFRA_CONFIG;
    else process.env.VPN_PANEL_INFRA_CONFIG = prior;
  });
  Date.now = () => nowMs;
  process.env.VPN_PANEL_INFRA_CONFIG = fileURLToPath(new URL("../config/infrastructure.example.json", import.meta.url));
  const { smartDnsPage } = await import("../src/pages.js");
  const { PROTECTED_PROXY_SUFFIXES } = await import("../src/smart-dns-policy.js");
  const { BEZ_CONTROL_DIRECT_CIDRS } = await import("../src/routing-rules.js");
  const all = {
    check: { input: "https://fixture.test/?q=<&", host: "fixture.test", route: "local-proxy",
      localRoute: "proxy", publicRoute: "direct", reason: "fixture <result>", matched: "fixture.test", vpnRoute: "vpn2" },
    draft: { catalog: { schemaVersion: 2, updatedAt: "draft", services: [] }, targets: [] },
    delivery: { state: "failed", desiredRevision: revision, updatedAt: "fixture", error: "fixture failure & note" },
    geoCatalog: { directory: "/fixture/<geo>", assets: [], availableFiles: [], generatedAt: "fixture" },
    smartEdge: { targets: [], targetsPath: "/fixture/edge", state: { activeEdgeId: "fixture" } },
    restrictedServices: { catalog: { services: [], sources: [], lanProxies: [], publicEdges: [], lanEdgeIp: "192.0.2.1" }, status: null },
    restrictedStatusError: "Could not read runtime status & counterpart",
    edgeError: "Edge operation failed",
  };
  const editor = { rules: [], revision, protectedSuffixes: PROTECTED_PROXY_SUFFIXES, controlCidrs: BEZ_CONTROL_DIRECT_CIDRS };
  for (const data of [{}, all, { edgeMessage: "User-visible <note>" }, { error: "Route check failed & safe" }] as (Partial<typeof all> & { edgeMessage?: string; error?: string })[]) {
    const expected = smartDnsPage({ policy, geoCatalog: data.geoCatalog, smartEdge: data.smartEdge,
      restrictedServices: data.restrictedServices, restrictedServicesStatusError: data.restrictedStatusError,
      serviceCatalog: data.draft, deliveryStatus: data.delivery, check: data.check,
      error: data.error, edgeMessage: data.edgeMessage, edgeError: data.edgeError,
    } as Parameters<typeof smartDnsPage>[0]);
    const p = spawnSync(runner!, ["smart-dns-page", "--json"], { input: JSON.stringify({ ...data, revision, rulesEditor: editor, nowMs }),
      encoding: "utf8", timeout: 5000 });
    assert.equal(p.status, 0, p.stderr);
    compareHtml(p.stdout, expected);
    assert.match(p.stdout, /href="\/admin\/smart-dns" class="sidebar-link active"/);
  }
  for (const rulesEditor of [undefined, { ...editor, revision: "b".repeat(64) }]) {
    const p = spawnSync(runner!, ["smart-dns-page", "--json"], { input: JSON.stringify({ revision, rulesEditor }),
      encoding: "utf8", timeout: 5000 });
    assert.notEqual(p.status, 0);
    assert.equal(p.stdout, "");
  }
});
