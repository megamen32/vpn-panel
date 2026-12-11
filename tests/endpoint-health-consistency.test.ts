import test from "node:test";
import assert from "node:assert/strict";
import { adminPage } from "../src/pages.js";
import { orderPublicSubscriptionEndpoints } from "../src/subscriptions.js";
import type { Endpoint } from "../src/types.js";
import type { EndpointHealth } from "../src/repository.js";

const now = Date.now();
const fallback: Endpoint = {
  id: "fi-helsinki-relay", label: "Finland", kind: "vless-reality",
  address: "192.0.2.1", port: 443, profile_id: "fi-helsinki-relay",
  enabled: true, sort_order: 1,
  config: { public_catalog: true, public_key: "test-public-key", short_id: "01234567" },
};
function endpoint(id: string): Endpoint {
  return { ...fallback, id, label: id, profile_id: id, sort_order: 0 };
}
function evidence(id: string, pass: number, fail: number, ageMinutes = 1): EndpointHealth {
  return {
    endpoint_id: id, latency_ms: 500, speed_mbps: null, exit_ip: "198.51.100.1",
    pass_count: pass, fail_count: fail, sites: [],
    checked_at: new Date(now - ageMinutes * 60_000).toISOString(),
  };
}
function visibleStatus(target: Endpoint, health?: EndpointHealth): string | undefined {
  const html = adminPage({
    users: [], endpoints: [target], health: health ? [health] : [],
    baseUrl: "https://vpn.example.com", totalDevices: 0,
  });
  return html.match(/class="health-status-dot (alive|dead|unknown)"/)?.[1];
}
function published(target: Endpoint, health?: EndpointHealth): boolean {
  const selected = orderPublicSubscriptionEndpoints(
    [target, fallback], [], [...(health ? [health] : []), evidence(fallback.id, 3, 0)], now,
  );
  return selected.some((item) => item.id === target.id);
}

for (const [id, pass, fail] of [
  ["full-us-relay", 4, 3],
  ["us-grpc", 4, 2],
  ["smart-us-relay", 2, 0],
  ["full-us-relay", 0, 3],
] as const) {
  test(`retained ${id} reserve at ${pass}/${pass + fail} stays visibly unhealthy`, () => {
    const target = endpoint(id);
    const health = evidence(id, pass, fail);
    assert.equal(published(target, health), pass > 0, "fully failed transport must be quarantined");
    assert.equal(visibleStatus(target, health), "dead");
  });
}

test("a fresh proven US endpoint is green and published", () => {
  const target = endpoint("full-us-relay");
  const health = evidence(target.id, 3, 0);
  assert.equal(published(target, health), true);
  assert.equal(visibleStatus(target, health), "alive");
});

for (const [label, ageMinutes] of [
  ["older than 75 minutes", 76],
  ["older than one day", 1441],
  ["from the future", -1],
] as const) {
  test(`retained reserve with evidence ${label} stays visibly unknown`, () => {
    const target = endpoint("full-us-relay");
    const health = evidence(target.id, 3, 0, ageMinutes);
    assert.equal(published(target, health), true);
    assert.equal(visibleStatus(target, health), "unknown");
  });
}

test("a reserve without any measurement stays unknown", () => {
  const target = endpoint("full-us-relay");
  assert.equal(published(target), true);
  assert.equal(visibleStatus(target), "unknown");
});

test("an unhealthy duplicate is omitted when its exit already has a healthy relay", () => {
  const target = endpoint("full-us-relay");
  const healthy = endpoint("smart-us-relay");
  const health = evidence(target.id, 0, 3);
  const selected = orderPublicSubscriptionEndpoints(
    [target, healthy, fallback], [], [health, evidence(healthy.id, 3, 0), evidence(fallback.id, 3, 0)], now,
  );
  assert.ok(!selected.some((row) => row.id === target.id));
  assert.ok(selected.some((row) => row.id === healthy.id));
  assert.equal(visibleStatus(target, health), "dead");
});
