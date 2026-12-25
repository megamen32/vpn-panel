import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { runInNewContext } from "node:vm";
import type { HaosPolicyDeliveryStatus } from "../src/haos-policy-sync.js";
import type { SmartDnsPolicy } from "../src/smart-dns-policy.js";

const runner = process.env.BEZ_PANEL_SMART_DNS_TEST_BIN;
const policy: SmartDnsPolicy = {
  defaultRoute: "proxy", localDefaultRoute: "direct", directSuffixes: ["test"],
  directDomains: [], proxySuffixes: [], proxyDomains: [], localProxySuffixes: [],
  localProxyDomains: [], updatedAt: "2026-01-01T00:00:00Z",
};

function candidate(input: unknown) {
  return spawnSync(runner!, ["smart-dns-delivery", "--json"], { input: JSON.stringify(input),
    encoding: "utf8", timeout: 5000 });
}

test("native delivery island preserves status, retry action and poller in the actual Smart DNS page", { skip: !runner }, async (t) => {
  const previous = process.env.VPN_PANEL_INFRA_CONFIG;
  t.after(() => {
    if (previous === undefined) delete process.env.VPN_PANEL_INFRA_CONFIG;
    else process.env.VPN_PANEL_INFRA_CONFIG = previous;
  });
  process.env.VPN_PANEL_INFRA_CONFIG = fileURLToPath(new URL("../config/infrastructure.example.json", import.meta.url));
  const { smartDnsPage } = await import("../src/pages.js");
  const section = /<section class="card" id="policy-delivery"[\s\S]*?<\/section>\s*<script>[\s\S]*?<\/script>/;
  const revision = "a".repeat(64);
  const updatedAt = "2026-01-01T00:00:00Z";
  const cases: HaosPolicyDeliveryStatus[] = ["pending", "applying", "applied", "failed", "disabled"].map(
    (state) => ({ state: state as HaosPolicyDeliveryStatus["state"], desiredRevision: revision, requestedAt: updatedAt,
      updatedAt, error: state === "failed" ? "Not applied <failure> & \" retry" : undefined,
      targets: { haos: { appliedPolicyRevision: revision }, standby: { appliedPolicyRevision: "b".repeat(64) } } }),
  );
  cases.push({ ...cases[2]!, targets: { haos: { appliedPolicyRevision: revision }, standby: { appliedPolicyRevision: revision } } });
  for (const status of cases) {
    const expected = smartDnsPage({ policy, deliveryStatus: status }).match(section)?.[0];
    assert.ok(expected);
    const native = candidate(status);
    assert.equal(native.status, 0, native.stderr);
    assert.equal(native.stdout, expected);
    assert.match(native.stdout, /action="\/api\/admin\/smart-dns\/apply"/);
    assert.match(native.stdout, /fetch\('\/api\/admin\/smart-dns\/delivery'/);
  }
  assert.equal(smartDnsPage({ policy }).match(section), null);
  const missing = candidate(null);
  assert.equal(missing.status, 0, missing.stderr);
  assert.equal(missing.stdout, "");
  const malformed = candidate({ ...cases[2], state: "invented" });
  assert.notEqual(malformed.status, 0);
  assert.equal(malformed.stdout, "");
});

test("retained delivery poller reports a newer revision or a read failure without claiming confirmation", { skip: !runner }, async () => {
  const desiredRevision = "a".repeat(64);
  const rendered = candidate({ state: "pending", desiredRevision, updatedAt: "fixture" });
  assert.equal(rendered.status, 0, rendered.stderr);
  const script = rendered.stdout.match(/<script>([\s\S]*?)<\/script>/)?.[1];
  assert.ok(script);
  for (const newer of [false, true]) {
    const els = new Map([
      ["policy-delivery-state", { textContent: "Saved; waiting for delivery" }],
      ["policy-delivery-targets", { textContent: "HAOS: unconfirmed · Standby: unconfirmed" }],
      ["policy-delivery-error", { textContent: "" }],
    ]);
    const timers: (() => Promise<void>)[] = [];
    runInNewContext(script, {
      document: { getElementById: (id: string) => els.get(id) },
      fetch: async (url: string, opts: { cache: string }) => {
        assert.equal(url, "/api/admin/smart-dns/delivery");
        assert.equal(opts.cache, "no-store");
        return { ok: newer, json: async () => ({ desiredRevision: "b".repeat(64), state: "applied" }) };
      },
      setTimeout: (callback: () => Promise<void>, delay: number) => {
        assert.equal(delay, 3000);
        timers.push(callback);
      },
    }, { timeout: 500 });
    assert.equal(timers.length, 1);
    await timers.shift()!();
    assert.equal(timers.length, 0);
    assert.equal(els.get("policy-delivery-targets")?.textContent, "HAOS: unconfirmed · Standby: unconfirmed");
    if (newer) assert.match(els.get("policy-delivery-state")!.textContent, /Newer rules were saved/);
    else assert.match(els.get("policy-delivery-error")!.textContent, /Could not refresh delivery status/);
  }
});
