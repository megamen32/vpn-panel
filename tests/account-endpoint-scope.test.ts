import assert from "node:assert/strict";
import test from "node:test";
import {
  orderAccountSubscriptionEndpoints,
  plainSubscription,
  v2raySubscription,
  type ClientBundle,
} from "../src/subscriptions.js";
import type { Endpoint } from "../src/types.js";
import type { EndpointHealth } from "../src/repository.js";
import type { VpnTestEndpointScore } from "../src/vpn-test-telemetry.js";
import type { SecureConfig } from "../src/secure-config.js";

const now = Date.parse("2026-11-16T00:00:00Z");
const endpoints: Endpoint[] = [
  { id: "failed", label: "failed", kind: "vless-reality", address: "192.0.2.4", port: 443,
    profile_id: "failed", enabled: true, sort_order: 0,
    config: { public_catalog: true, public_key: "test", short_id: "abcd", sni: "example.test" } },
  { id: "unknown", label: "unknown", kind: "vless-reality", address: "192.0.2.3", port: 443,
    profile_id: "unknown", enabled: true, sort_order: 1,
    config: { public_catalog: false, public_key: "test", short_id: "abcd", sni: "example.test" } },
  { id: "good-fast", label: "good-fast", kind: "vless-reality", address: "192.0.2.1", port: 443,
    profile_id: "good-fast", enabled: true, sort_order: 3,
    config: { public_catalog: false, public_key: "test", short_id: "abcd", sni: "example.test" } },
  { id: "good-slow", label: "good-slow", kind: "vless-reality", address: "192.0.2.2", port: 443,
    profile_id: "good-slow", enabled: true, sort_order: 2,
    config: { public_catalog: true, public_key: "test", short_id: "abcd", sni: "example.test" } },
  { id: "disabled", label: "disabled", kind: "vless-reality", address: "192.0.2.5", port: 443,
    profile_id: "disabled", enabled: false, sort_order: 4,
    config: { public_catalog: true, public_key: "test", short_id: "abcd", sni: "example.test" } },
];
function evidence(id: string, passes: number, fails: number): EndpointHealth {
  return { endpoint_id: id, checked_at: new Date(now - 5000).toISOString(),
    pass_count: passes, fail_count: fails, latency_ms: id === "good-fast" ? 40 : 1000,
    speed_mbps: 8, exit_ip: "198.51.100.1", sites: [] };
}
const health = [
  evidence("good-fast", 15, 0),
  evidence("good-slow", 10, 1),
  evidence("failed", 0, 8),
];
const score = (id: string, value: number): VpnTestEndpointScore => ({
  endpointId: id, score: value, effectiveObservations: 22,
  passed: value, endpointFailures: 22 - Math.min(value, 22), runnerErrors: 0,
  telegramMedianMs: 300, telegramP95Ms: 600,
});

test("default All retains known-good, unknown, and failed and ranks measured quality first", () => {
  const source = structuredClone(endpoints);
  const scores = [score("good-fast", 95), score("good-slow", 75), score("failed", 0)];
  const selected = orderAccountSubscriptionEndpoints(endpoints, scores, health, "all", now);
  assert.deepEqual(selected.map((item) => item.id),
    ["good-fast", "good-slow", "unknown", "failed"]);
  assert.deepEqual(endpoints, source, "sorting must not mutate assignment rows");
  assert.deepEqual(orderAccountSubscriptionEndpoints(endpoints, scores, health, undefined, now)
    .map((item) => item.id), selected.map((item) => item.id));
});

test("Working only restricts to freshly verified routes but retains quality order", () => {
  const selected = orderAccountSubscriptionEndpoints(endpoints,
    [score("good-fast", 95), score("good-slow", 75)], health, "working", now);
  assert.deepEqual(selected.map((item) => item.id), ["good-fast", "good-slow"]);
});

test("Working only never publishes an empty subscription when no route is freshly verified", () => {
  const stale = health.map((row) => ({ ...row, checked_at: new Date(now - 90 * 60000).toISOString() }));
  // A stale prober or a broad outage falls back to the All order instead of
  // handing every client an empty list.
  assert.deepEqual(orderAccountSubscriptionEndpoints(endpoints, [], stale, "working", now).map((item) => item.id),
    orderAccountSubscriptionEndpoints(endpoints, [], stale, "all", now).map((item) => item.id));
  assert.equal(orderAccountSubscriptionEndpoints(endpoints, [], stale, "working", now).length, 4);
  assert.deepEqual(orderAccountSubscriptionEndpoints(endpoints, [], [], "working", now).length, 4);
});

test("Working only recovers a route after successful checks", () => {
  assert.deepEqual(orderAccountSubscriptionEndpoints(endpoints, [], [evidence("failed", 4, 0)], "working", now)
    .map((item) => item.id), ["failed"]);
});

test("all formats preserve the same sorted account endpoints", () => {
  const selected = orderAccountSubscriptionEndpoints(endpoints, [], health, "all", now);
  const bundle: ClientBundle = { accountId: "1", clientId: "2", login: "qa",
    displayName: "QA", token: "qa-token", xrayUuid: "11111111-1111-4111-8111-111111111111",
    endpoints: selected };
  const secure: SecureConfig = {
    defaults: { fingerprint: "chrome", flow: "xtls-rprx-vision", sni: "example.test",
      domain_strategy: "IPIfNonMatch" }, nodes: [], server_configs: {},
    happ: { provider_code: "test", auth_key: "", base_url: "https://example.test" },
    vps: { host: "", port: 22, username: "", password: "", private_key: "",
      passphrase: "", label: "" }, vps_list: [],
  };
  const plain = plainSubscription(bundle, secure);
  assert.equal(Buffer.from(v2raySubscription(bundle, secure), "base64").toString("utf8"), plain);
  const names = plain.trim().split("\n").map((link) => decodeURIComponent(new URL(link).hash.slice(1)));
  assert.deepEqual(names, selected.map((row) => row.label));
});
