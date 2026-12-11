import test from "node:test";
import assert from "node:assert/strict";
import { Buffer } from "node:buffer";
import { parse } from "yaml";
import {
  happJsonSubscription,
  orderPublicSubscriptionEndpoints,
  plainSubscription,
  singBoxSubscription,
  v2raySubscription,
  xrayClientSubscription,
  type ClientBundle,
} from "../src/subscriptions.js";
import { clashSubscription } from "../src/clash-subscription.js";
import type { Endpoint } from "../src/types.js";
import type { EndpointHealth } from "../src/repository.js";
import type { SecureConfig } from "../src/secure-config.js";
import type { VpnTestEndpointScore } from "../src/vpn-test-telemetry.js";

const now = Date.parse("2026-11-08T02:00:00Z");

function endpoint(id: string, sortOrder = 0, overrides: Partial<Endpoint> = {}): Endpoint {
  const base: Endpoint = {
    id, label: id, kind: "vless-reality", address: "192.0.2.17", port: 443,
    profile_id: id, enabled: true, sort_order: sortOrder,
    config: { public_catalog: true, public_key: "test-public-key", short_id: "01234567", sni: "relay.example.com" },
  };
  return { ...base, ...overrides, config: { ...base.config, ...overrides.config } };
}

const ids = [
  "smart-us-relay", "full-us-relay", "us-reality",
  "smart-de-relay", "full-de-relay", "fi-helsinki-relay", "fi-cdn",
];
const candidates = ids.map((id, index) => endpoint(id, index));
const primaryIds = ["smart-us-relay", "smart-de-relay", "fi-helsinki-relay"];

function telemetry(rows: Endpoint[], value = 95): VpnTestEndpointScore[] {
  return rows.map((row) => ({
    endpointId: row.id, score: value, passed: value > 0 ? 21 : 0,
    effectiveObservations: 22, endpointFailures: value > 0 ? 1 : 22, runnerErrors: 0,
    telegramMedianMs: 330, telegramP95Ms: 900,
  }));
}

function evidence(id: string, pass: number, fail: number, ageMinutes = 10, latencyMs = 500): EndpointHealth {
  return {
    endpoint_id: id, latency_ms: latencyMs, speed_mbps: 12, exit_ip: "198.51.100.42",
    pass_count: pass, fail_count: fail, sites: [],
    checked_at: new Date(now - ageMinutes * 60_000).toISOString(),
  };
}

function selectedIds(rows: Endpoint[], health: EndpointHealth[] = [], scores = telemetry(rows)): string[] {
  return orderPublicSubscriptionEndpoints(rows, scores, health, now).map((row) => row.id);
}

test("new successful tunnel verdict overrides older poor telemetry for the same exit", () => {
  const rows = candidates.slice(0, 3);
  const health = rows.map((row) => evidence(row.id, row.id === "full-us-relay" ? 21 : 0, row.id === "full-us-relay" ? 1 : 22));
  assert.deepEqual(selectedIds(rows, health, telemetry(rows, 0)), ["full-us-relay"]);
});

for (const workingCount of [3, 2, 1, 0]) {
  test(`VPN with ${workingCount} healthy exits publishes only proven good transports`, () => {
    const working = primaryIds.slice(0, workingCount);
    const health = candidates.map((row) => evidence(row.id, working.includes(row.id) ? 20 : 0, working.includes(row.id) ? 2 : 22));
    const selected = selectedIds(candidates, health);
    assert.deepEqual(new Set(selected), new Set(working));
    assert.equal(selected.length, workingCount);
  });
}

test("countries sharing one ingress remain distinct exits", () => {
  const rows = ["full-us-relay", "full-de-relay", "fi-helsinki-relay"].map((id, index) => endpoint(id, index));
  const health = rows.map((row) => evidence(row.id, row.id.startsWith("fi-") ? 3 : 0, row.id.startsWith("fi-") ? 0 : 3));
  const selected = selectedIds(rows, health);
  assert.equal(selected[0], "fi-helsinki-relay");
  assert.deepEqual(selected, ["fi-helsinki-relay"]);
});

test("explicit VPS identity preserves two independent exits in the same country", () => {
  const rows = [
    endpoint("us-east-a", 0, { config: { exit_vps_id: "usa-east", relay_entry: true } }),
    endpoint("us-east-b", 1, { config: { exit_vps_id: "usa-east", relay_entry: true } }),
    endpoint("us-west-a", 2, { config: { exit_vps_id: "usa-west", relay_entry: true } }),
    endpoint("us-west-b", 3, { config: { exit_vps_id: "usa-west", relay_entry: true } }),
  ];
  assert.deepEqual(selectedIds(rows, rows.map((row) => evidence(row.id, 0, 3))), []);
});

test("explicit VPS identity takes precedence over legacy country labels", () => {
  const rows = [
    endpoint("full-us-relay", 0, { config: { exit_vps_id: "same-vps" } }),
    endpoint("full-de-relay", 1, { config: { exit_vps_id: "same-vps" } }),
  ];
  assert.deepEqual(selectedIds(rows, rows.map((row) => evidence(row.id, 0, 3))), []);
});

test("unlabelled catalog exits use their address instead of one unknown group", () => {
  const rows = [
    endpoint("custom-alpha", 0, { address: "198.51.100.1" }),
    endpoint("custom-beta", 1, { address: "198.51.100.1" }),
    endpoint("custom-gamma", 2, { address: "198.51.100.2" }),
  ];
  assert.deepEqual(selectedIds(rows, rows.map((row) => evidence(row.id, 0, 3))), []);
});

test("fallback never resurrects disabled, private or unassigned endpoints", () => {
  const rows = [
    endpoint("full-us-relay", 0, { enabled: false }),
    endpoint("private-diagnostic", 1, { config: { public_catalog: false } }),
    endpoint("fi-helsinki-relay", 2),
  ];
  const health = [...rows.map((row) => evidence(row.id, 0, 3)), evidence("full-de-relay", 3, 0)];
  assert.deepEqual(selectedIds(rows, health), []);
});

test("two fresh successes beat a failed route with a higher historical score", () => {
  const rows = candidates.slice(0, 3);
  const scores = telemetry(rows).map((row) => ({ ...row, score: row.endpointId === "full-us-relay" ? 0 : 100 }));
  const health = [evidence("smart-us-relay", 0, 3), evidence("full-us-relay", 2, 0), evidence("us-reality", 0, 3)];
  const before = structuredClone(health);
  assert.deepEqual(selectedIds(rows, health, scores), ["full-us-relay"]);
  assert.deepEqual(health, before, "publication must not rewrite measured health");
});

test("fresh partial success is preferred to an older proven route", () => {
  const rows = candidates.slice(0, 2);
  assert.deepEqual(selectedIds(rows, [
    evidence("smart-us-relay", 3, 0, 90),
    evidence("full-us-relay", 2, 0, 1),
  ]), ["full-us-relay", "smart-us-relay"]);
});

test("recent proven route wins over unknown and currently failed alternatives", () => {
  const rows = candidates.slice(0, 3);
  assert.deepEqual(selectedIds(rows, [
    evidence("smart-us-relay", 3, 0, 90),
    evidence("us-reality", 0, 3),
  ]), ["smart-us-relay"]);
});

test("an unknown relay is retained before a currently failed relay", () => {
  const rows = candidates.slice(0, 2);
  assert.deepEqual(selectedIds(rows, [evidence("smart-us-relay", 0, 3)]), ["full-us-relay"]);
});

test("fresh success ratio and latency rank degraded alternatives before old scores", () => {
  const rows = candidates.slice(0, 2);
  const scores = telemetry(rows).map((row) => ({ ...row, score: row.endpointId === "smart-us-relay" ? 100 : 0 }));
  assert.deepEqual(selectedIds(rows, [
    evidence("smart-us-relay", 1, 2, 1, 100),
    evidence("full-us-relay", 2, 2, 1, 3000),
  ], scores), ["full-us-relay", "smart-us-relay"]);
  assert.deepEqual(selectedIds(rows, [
    evidence("smart-us-relay", 2, 2, 1, 3000),
    evidence("full-us-relay", 2, 2, 1, 400),
  ], scores), ["full-us-relay", "smart-us-relay"]);
});

test("healthy Finland ranks before a failed US reserve with a higher historic score", () => {
  const rows = [endpoint("full-us-relay", 0), endpoint("fi-helsinki-relay", 1)];
  const scores = telemetry(rows).map((row) => ({ ...row, score: row.endpointId === "full-us-relay" ? 100 : 0 }));
  assert.deepEqual(selectedIds(rows, [
    evidence("full-us-relay", 0, 3),
    evidence("fi-helsinki-relay", 3, 0),
  ], scores), ["fi-helsinki-relay"]);
});

test("unmeasured new client retains the bootstrap catalog", () => {
  assert.deepEqual(selectedIds(candidates), ids);
});

test("poor historical scores cannot remove every endpoint of an exit", () => {
  assert.deepEqual(new Set(selectedIds(candidates, [], telemetry(candidates, 0))), new Set(primaryIds));
});

test("explicit publish-all remains distinct from retaining one reserve per exit", () => {
  const health = candidates.map((row) => evidence(row.id, 0, 3));
  const previous = process.env.VPN_PANEL_PUBLISH_ALL_ENDPOINTS;
  try {
    process.env.VPN_PANEL_PUBLISH_ALL_ENDPOINTS = "false";
    assert.deepEqual(new Set(selectedIds(candidates, health)), new Set());
    process.env.VPN_PANEL_PUBLISH_ALL_ENDPOINTS = "true";
    assert.deepEqual(new Set(selectedIds(candidates, health)), new Set(ids));
  } finally {
    if (previous === undefined) delete process.env.VPN_PANEL_PUBLISH_ALL_ENDPOINTS;
    else process.env.VPN_PANEL_PUBLISH_ALL_ENDPOINTS = previous;
  }
});

const secure: SecureConfig = {
  defaults: { fingerprint: "firefox", flow: "xtls-rprx-vision", sni: "relay.example.com", domain_strategy: "IPIfNonMatch" },
  nodes: [], server_configs: {},
  happ: { provider_code: "test", auth_key: "", base_url: "https://happ.example.com" },
  vps: { host: "", port: 22, username: "", password: "", private_key: "", passphrase: "", label: "" },
  vps_list: [],
};

function bundle(endpoints: Endpoint[]): ClientBundle {
  return {
    accountId: "test-account", clientId: "test-client", displayName: "Test", login: "test",
    xrayUuid: "11111111-1111-4111-8111-111111111111", token: "test-token", endpoints,
  };
}

function outboundTags(config: Record<string, unknown>): string[] {
  return (config.outbounds as Array<Record<string, unknown>>).map((row) => String(row.tag));
}

test("AUTO fails closed when no Hysteria2 transport is available", () => {
  const rows = [endpoint("us-reality", 0), endpoint("full-us-relay", 1), endpoint("fi-helsinki-relay", 2)];
  const health = rows.map((row) => evidence(row.id, 3, 0));
  const selected = orderPublicSubscriptionEndpoints(rows, telemetry(rows), health, now);
  assert.deepEqual(new Set(selected.map((row) => row.id)), new Set(rows.map((row) => row.id)));
  const client = bundle(selected);
  const plain = plainSubscription(client, secure);
  const names = plain.trim().split("\n").map((link) => decodeURIComponent(new URL(link).hash.slice(1)));
  assert.ok(names.some((name) => name.includes("full-us-relay")));
  assert.equal(Buffer.from(v2raySubscription(client, secure), "base64").toString("utf8"), plain);
  assert.ok(outboundTags(xrayClientSubscription(client, secure)).includes("full-us-relay"));
  assert.ok(outboundTags(singBoxSubscription(client, secure, { mode: "all" })).includes("full-us-relay"));
  const clash = parse(clashSubscription(client, secure, { mode: "all" })) as { proxies: Array<{ name: string }> };
  assert.ok(clash.proxies.some((proxy) => proxy.name.includes("full-us-relay")));
  assert.throws(() => happJsonSubscription(client, secure, { rules: [] }), /No verified Russian relay hop/);
});

test("a data-declared VLESS relay does not become the Hysteria2 AUTO fallback", () => {
  const rows = [
    endpoint("full-us-relay", 0, { config: { exit_vps_id: "usa-first" } }),
    endpoint("us-second-hop", 1, { config: { exit_vps_id: "usa-second", relay_entry: true } }),
    endpoint("fi-helsinki-relay", 2),
  ];
  const health = rows.map((row) => evidence(row.id, row.id === "fi-helsinki-relay" ? 3 : 0, row.id === "fi-helsinki-relay" ? 0 : 3));
  const selected = orderPublicSubscriptionEndpoints(rows, telemetry(rows), health, now);
  assert.throws(() => happJsonSubscription(bundle(selected), secure, { rules: [] }), /No verified Russian relay hop/);
});
