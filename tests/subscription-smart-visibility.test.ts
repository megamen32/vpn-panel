import test from "node:test";
import assert from "node:assert/strict";
import { Buffer } from "node:buffer";
import { parse } from "yaml";
import {
  endpointHealthStatus,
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

const now = Date.parse("2026-11-08T05:00:00Z");
const secure: SecureConfig = {
  defaults: { fingerprint: "firefox", flow: "xtls-rprx-vision", sni: "relay.example.test", domain_strategy: "IPIfNonMatch" },
  nodes: [], server_configs: {},
  happ: { provider_code: "test", auth_key: "", base_url: "https://happ.example.test" },
  vps: { host: "", port: 22, username: "", password: "", private_key: "", passphrase: "", label: "" },
  vps_list: [],
};

function endpoint(id: string, sortOrder: number, overrides: Partial<Endpoint> = {}): Endpoint {
  const base: Endpoint = {
    id, label: id, kind: "vless-reality", address: "192.0.2.10", port: 443,
    profile_id: id, enabled: true, sort_order: sortOrder,
    config: { public_catalog: true, public_key: "test-public-key", short_id: "01234567", sni: "relay.example.test" },
  };
  return { ...base, ...overrides, config: { ...base.config, ...overrides.config } };
}

function health(id: string, pass: number, fail: number): EndpointHealth {
  return {
    endpoint_id: id, latency_ms: 500, speed_mbps: null, exit_ip: "198.51.100.42",
    pass_count: pass, fail_count: fail, checked_at: new Date(now - 60_000).toISOString(), sites: [],
  };
}

function score(id: string, value: number): VpnTestEndpointScore {
  return { endpointId: id, score: value, passed: value, effectiveObservations: 100,
    endpointFailures: 100 - value, runnerErrors: 0, telegramMedianMs: 300, telegramP95Ms: 900 };
}

function bundle(endpoints: Endpoint[]): ClientBundle {
  return { accountId: "test-account", clientId: "test-client", displayName: "Test", login: "test",
    xrayUuid: "11111111-1111-4111-8111-111111111111", token: "test-token", endpoints };
}

function tags(config: Record<string, unknown>): string[] {
  return (config.outbounds as Array<Record<string, unknown>>).map((outbound) => String(outbound.tag));
}

test("ordinary formats keep healthy Smart DE while quarantining failed Smart US and mobile profiles", () => {
  const rows = [
    endpoint("smart-de-relay", 0, { config: { exit_vps_id: "de" } }),
    endpoint("full-de-relay", 1, { config: { exit_vps_id: "de" } }),
    endpoint("smart-us-relay", 2, { config: { exit_vps_id: "us" } }),
    endpoint("full-us-relay", 3, { config: { exit_vps_id: "us" } }),
    endpoint("smart-de-relay-mobile", 4, { config: { exit_vps_id: "de", public_catalog: false } }),
    endpoint("smart-us-relay-mobile", 5, { config: { exit_vps_id: "us", public_catalog: false } }),
  ];
  const evidence = rows.map((row) => {
    const failed = row.id === "smart-us-relay" || row.id.endsWith("-mobile");
    return health(row.id, failed ? 0 : 3, failed ? 3 : 0);
  });
  const original = structuredClone({ rows, evidence });
  const selected = orderPublicSubscriptionEndpoints(rows,
    rows.map((row) => score(row.id, row.id === "smart-us-relay" ? 99 : 0)), evidence, now);
  const ids = selected.map((row) => row.id);
  assert.deepEqual(new Set(ids), new Set(["smart-de-relay", "full-de-relay", "full-us-relay"]));
  assert.equal(ids.length, 3, "quarantined Smart and excluded mobile profiles must not be emitted");
  assert.ok(!ids.includes("smart-us-relay"));
  assert.equal(endpointHealthStatus(evidence.find((row) => row.endpoint_id === "smart-us-relay"), now), false);
  assert.deepEqual({ rows, evidence }, original, "visibility must not alter configuration or health evidence");

  const client = bundle(selected);
  const plain = plainSubscription(client, secure);
  assert.equal(Buffer.from(v2raySubscription(client, secure), "base64").toString("utf8"), plain);
  const plainNames = plain.trim().split("\n").map((link) => decodeURIComponent(new URL(link).hash.slice(1)));
  const clash = parse(clashSubscription(client, secure, { mode: "all" })) as { proxies: Array<{ name: string }> };
  const rendered = [
    plainNames, clash.proxies.map((proxy) => proxy.name),
    tags(xrayClientSubscription(client, secure)),
    tags(singBoxSubscription(client, secure, { mode: "all" })),
  ];
  for (const names of rendered) {
    for (const id of ["smart-de-relay", "full-us-relay"]) {
      assert.ok(names.some((name) => name.includes(id)), `${id} must survive ordinary rendering`);
    }
    assert.ok(!names.some((name) => name.includes("smart-us-relay")), "failed Smart US must not be published");
    assert.ok(!names.some((name) => name.includes("-mobile")), "catalog exclusions must survive rendering");
  }
  assert.throws(() => happJsonSubscription(client, secure, { rules: [] }), /No verified Russian relay hop/);
});

test("Smart retention does not resurrect disabled, explicitly excluded or unassigned profiles", () => {
  const rows = [
    endpoint("full-us-relay", 0),
    endpoint("smart-us-relay", 1, { config: { public_catalog: false } }),
    endpoint("smart-de-relay", 2, { enabled: false }),
    endpoint("smart-us-relay-mobile", 3, { config: { public_catalog: false } }),
    endpoint("smart-gb-relay", 4, { config: { public_catalog: false } }),
  ];
  const evidence = rows.map((row) => health(row.id, row.id === "full-us-relay" ? 3 : 0, row.id === "full-us-relay" ? 0 : 3));
  evidence.push(health("smart-fi-relay", 3, 0));
  const selected = orderPublicSubscriptionEndpoints(rows, [], evidence, now);
  assert.deepEqual(selected.map((row) => row.id), ["full-us-relay"]);
});

test("a represented exit retains only its best eligible Smart reserve and keeps its degraded verdict", () => {
  const rows = [
    endpoint("full-us-relay", 0, { config: { exit_vps_id: "us" } }),
    endpoint("smart-us-relay", 1, { config: { exit_vps_id: "us" } }),
    endpoint("smart-us-relay-mobile", 2, { config: { exit_vps_id: "us", relay_entry: true } }),
  ];
  const evidence = [health(rows[0].id, 3, 0), health(rows[1].id, 0, 3), health(rows[2].id, 1, 2)];
  const selected = orderPublicSubscriptionEndpoints(rows,
    rows.map((row) => score(row.id, row.id === "smart-us-relay" ? 99 : 0)), evidence, now);
  assert.deepEqual(selected.map((row) => row.id), ["full-us-relay", "smart-us-relay-mobile"]);
  assert.equal(endpointHealthStatus(evidence[2], now), false);
});
