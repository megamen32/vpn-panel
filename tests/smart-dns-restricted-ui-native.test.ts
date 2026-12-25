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

test("native restricted service evidence distinguishes absence, stale status and actual lane reports", { skip: !runner }, async (t) => {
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
  const catalog = {
    lanEdgeIp: "192.0.2.10", lanDnsServer: "192.0.2.11", updatedAt: "rev", sources: [
      { repository: "Ref <repo>", homepage: "https://source.test/", href: "https://source.test/",
        refreshHours: 3, feeds: ["ready", "skipped", "failed", "none"].map(id => ({ id })) },
      { repository: "Unsafe ref", homepage: "javascript:fixture", href: "javascript:fixture", refreshHours: 4, feeds: [] },
    ],
    publicEdges: [{ id: "edge", ip: "192.0.2.12", label: "Public & primary" }],
    lanProxies: [{ id: "proxy", label: "LAN proxy", url: "http://proxy.test/" }],
    services: [
      { id: "local", label: "Local <fixture>", restriction: "review", domains: ["local.test"], route: "local-proxy" },
      { id: "both", label: "Remote", restriction: "other", domains: ["other.test", "n.test"], route: "proxy" },
      { id: "observe", label: "Observe", restriction: "observe", domains: [], route: "observe" },
    ],
  };
  const status = {
    generatedAt: "2026-01-01T11:00:00.000Z", catalogUpdatedAt: "rev", durationMs: 42, rows: [
      { id: "local", externalFeeds: ["ready"], lanes: {
        lan_consumer: { attempts: 2, successes: 2, stability: "stable", reachable: true, httpCode: 204,
          latencyMs: 14.25, remoteIp: "192.0.2.14" },
        edge: { attempts: 2, successes: 1, stability: "flaky", reachable: true, error: "fixture <flaky>" },
        custom: { attempts: 2, successes: 0, stability: "down", reachable: false },
      } },
      { id: "both", externalFeeds: [], lanes: {
        lan_consumer: { attempts: 0, successes: 0, stability: "unknown", reachable: false, error: "skipped" },
        edge: { attempts: 1, successes: 1, stability: "stable", reachable: false },
      } },
    ],
    laneDefinitions: [
      { id: "edge", label: "Measured public", kind: "edge" }, { id: "lan_consumer", label: "LAN", kind: "lan" },
      { id: "custom", label: "Fixture", kind: "custom" },
    ],
    summary: { edge: { stable: 0, flaky: 1, down: 0, skipped: 0 } },
    feeds: [
      { id: "ready", state: "ok", ruleCount: 12, fetchedAt: "fixture" },
      { id: "skipped", state: "skipped" },
      { id: "failed", state: "error", error: "could not load <feed>" },
    ],
  };
  for (const [view, message] of [
    [null, ""], [{ catalog, status: null }, ""], [{ catalog, status: null }, "Could not read runtime <error>"],
    [{ catalog, status }, ""], [{ catalog, status: { ...status, generatedAt: "broken" } }, ""],
    [{ catalog, status: { ...status, generatedAt: "2026-01-01T10:29:00.000Z" } }, ""],
    [{ catalog, status: { ...status, generatedAt: "2026-01-01T12:06:00.000Z" } }, ""],
    [{ catalog, status: { ...status, catalogUpdatedAt: "old" } }, ""],
  ] as const) {
    const expected = smartDnsPage({ policy,
      restrictedServices: view as unknown as Parameters<typeof smartDnsPage>[0]["restrictedServices"],
      restrictedServicesStatusError: message,
    }).match(/<details class="card" id="restricted-services">[\s\S]*?\n  <\/details>/)?.[0] ?? "";
    const generated = view?.status ? Date.parse(view.status.generatedAt) : NaN;
    const native = spawnSync(runner!, ["smart-dns-sections", "--json"], { input: JSON.stringify({
      restrictedServices: view, restrictedStatusError: message, nowMs, generatedMs: Number.isFinite(generated) ? generated : null,
    }), encoding: "utf8", timeout: 5000 });
    assert.equal(native.status, 0, native.stderr);
    const actual = JSON.parse(native.stdout).restrictedServices;
    assert.equal(typeof actual, "string");
    assert.equal(actual, expected);
    assert.doesNotMatch(actual, /href="javascript:/i);
  }
  const bad = spawnSync(runner!, ["smart-dns-sections", "--json"], { input: JSON.stringify({ restrictedServices: {} }),
    encoding: "utf8", timeout: 5000 });
  assert.notEqual(bad.status, 0);
  assert.equal(bad.stdout, "");
});
