import test from "node:test";
import assert from "node:assert/strict";
import { orderPublicSubscriptionEndpoints } from "../src/subscriptions.js";
import type { Endpoint } from "../src/types.js";
import type { EndpointHealth } from "../src/repository.js";
import type { VpnTestEndpointScore } from "../src/vpn-test-telemetry.js";

const now = Date.parse("2026-11-08T02:30:00Z");

function endpoint(id: string, sortOrder = 0, overrides: Partial<Endpoint> = {}): Endpoint {
  const base: Endpoint = {
    id, label: id, kind: "vless-reality", address: "192.0.2.17", port: 443,
    profile_id: id, enabled: true, sort_order: sortOrder,
    config: { public_catalog: true, public_key: "test-public-key", short_id: "01234567" },
  };
  return { ...base, ...overrides, config: { ...base.config, ...overrides.config } };
}

function evidence(id: string, pass: number, fail: number): EndpointHealth {
  return {
    endpoint_id: id, latency_ms: 500, speed_mbps: null, exit_ip: "198.51.100.42",
    pass_count: pass, fail_count: fail, sites: [],
    checked_at: new Date(now - 60_000).toISOString(),
  };
}

function score(id: string, value: number): VpnTestEndpointScore {
  return {
    endpointId: id, score: value, passed: value, effectiveObservations: 100,
    endpointFailures: 100 - value, runnerErrors: 0,
    telegramMedianMs: 300, telegramP95Ms: 900,
  };
}

function selectedIds(rows: Endpoint[], health: EndpointHealth[], scores: VpnTestEndpointScore[] = []): string[] {
  return orderPublicSubscriptionEndpoints(rows, scores, health, now).map((row) => row.id);
}

test("a confirmed failed explicit pin is quarantined without replacing the automatic reserve", () => {
  const best = endpoint("full-us-relay", 1);
  const pinned = endpoint("smart-us-relay", 0, { config: { subscription_pinned: true } });
  const selected = selectedIds(
    [pinned, best],
    [evidence(pinned.id, 0, 5), evidence(best.id, 2, 0)],
    [score(pinned.id, 95), score(best.id, 0)],
  );
  assert.deepEqual(selected, [best.id], "a failed pin must not replace a working automatic route");
});

test("a fresh healthy route remains first despite a failed pin's high historical score", () => {
  const healthy = endpoint("full-us-relay", 1);
  const pinned = endpoint("us-cdn", 0, { config: { subscription_pinned: true } });
  assert.deepEqual(selectedIds(
    [pinned, healthy],
    [evidence(pinned.id, 0, 5), evidence(healthy.id, 3, 0)],
    [score(pinned.id, 95), score(healthy.id, 0)],
  ), [healthy.id]);
});

test("confirmed failure still quarantines an eligible public pin and cannot revive private routes", () => {
  const healthy = endpoint("full-us-relay");
  const disabled = endpoint("smart-us-relay", 1, { enabled: false, config: { subscription_pinned: true } });
  const privateRoute = endpoint("us-private-diagnostic", 2, { config: { public_catalog: false, subscription_pinned: true } });
  const stringPin = endpoint("us-string-pin", 3, { config: { subscription_pinned: "true" } });
  const rows = [healthy, disabled, privateRoute, stringPin];
  const health = rows.map((row) => evidence(row.id, row.id === healthy.id ? 3 : 0, row.id === healthy.id ? 0 : 3));
  assert.deepEqual(selectedIds(rows, health), [healthy.id]);
  assert.deepEqual(
    selectedIds([stringPin], [evidence(stringPin.id, 0, 3)]),
    [],
    "a string value is not an explicit pin and a proven-dead endpoint is not a reserve",
  );
});

test("a healthy pin already selected automatically is emitted exactly once", () => {
  const pinned = endpoint("full-us-relay", 0, { config: { subscription_pinned: true } });
  const finland = endpoint("fi-helsinki-relay", 1);
  const selected = selectedIds(
    [pinned, finland],
    [evidence(pinned.id, 3, 0), evidence(finland.id, 3, 0)],
  );
  assert.equal(selected.filter((id) => id === pinned.id).length, 1);
  assert.equal(selected.length, 2);
  assert.deepEqual(new Set(selected), new Set([pinned.id, finland.id]));
});
