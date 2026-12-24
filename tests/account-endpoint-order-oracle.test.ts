import assert from "node:assert/strict";
import test from "node:test";
import { fileURLToPath } from "node:url";
import type { EndpointHealth } from "../src/repository.js";
import type { Endpoint } from "../src/types.js";
import type { VpnTestEndpointScore } from "../src/vpn-test-telemetry.js";

const now = Date.parse("2026-04-04T12:00:00Z");
const endpoint = (id: string, label = id): Endpoint => ({
  id, label, kind: "vless-reality", address: "192.0.2.1", port: 443,
  profile_id: id, enabled: true, sort_order: 0, config: {},
});
const health = (endpoint_id: string, pass_count: number): EndpointHealth => ({
  endpoint_id, pass_count, fail_count: 10 - pass_count, latency_ms: 10,
  speed_mbps: null, checked_at: new Date(now - 1000).toISOString(),
  exit_ip: null, sites: [],
});
const score = (endpointId: string, value: number): VpnTestEndpointScore => ({
  endpointId, score: value, effectiveObservations: 24,
  passed: 24, endpointFailures: 0, runnerErrors: 0,
  telegramMedianMs: null, telegramP95Ms: null,
});

async function loadOracle() {
  const prior = process.env.VPN_PANEL_INFRA_CONFIG;
  process.env.VPN_PANEL_INFRA_CONFIG = fileURLToPath(
    new URL("../config/infrastructure.example.json", import.meta.url),
  );
  try {
    return (await import("../src/subscriptions.js")).orderAccountSubscriptionEndpoints;
  } finally {
    if (prior === undefined) delete process.env.VPN_PANEL_INFRA_CONFIG;
    else process.env.VPN_PANEL_INFRA_CONFIG = prior;
  }
}

test("actual account sorter records a cycle and the V8 order of all six permutations", async () => {
  const order = await loadOracle();
  const scores = [score("A", 90), score("B", 80)];
  const observed = [health("A", 8), health("B", 10), health("C", 9)];
  // Same verified tier, even in Working: A beats B by score; B beats C and
  // C beats A by pass rate. This is not a comparator for a Rust total sort.
  const permutations = {
    ABC: "ABC", ACB: "BCA", BAC: "CAB",
    BCA: "BCA", CAB: "CAB", CBA: "ABC",
  };
  for (const scope of ["all", "working"] as const) {
    const ids = (input: string) => order(Array.from(input, (id) => endpoint(id)),
      scores, observed, scope, now).map(({ id }) => id).join("");
    for (const pair of ["AB", "BC", "CA"]) {
      assert.equal(ids(pair), pair);
      assert.equal(ids(Array.from(pair).reverse().join("")), pair);
    }
    for (const [input, expected] of Object.entries(permutations)) {
      assert.equal(ids(input), expected, `${scope}: ${input}`);
    }
  }
});

test("tie uses endpoint ID in the runtime locale, not byte order or display label", async (t) => {
  const order = await loadOracle();
  // Reversed labels deliberately cannot supply the tie-break.
  const rows = [endpoint("z", "a"), endpoint("ä", "b"), endpoint("a", "z")];
  const collator = new Intl.Collator();
  const locale = collator.resolvedOptions().locale;
  const expected = [...rows].map(({ id }) => id).sort(collator.compare);
  const observed = rows.map(({ id }) => health(id, 10));
  const scores = rows.map(({ id }) => score(id, 90));
  const ids = order(rows, scores, observed, "working", now).map(({ id }) => id);
  assert.deepEqual(ids, expected);
  if (locale === "en-US") assert.deepEqual(ids, ["a", "ä", "z"]);
  if (locale === "sv-SE") assert.deepEqual(ids, ["a", "z", "ä"]);
  t.diagnostic(`Node=${process.version}; ICU=${process.versions.icu}; locale=${locale}; ids=${ids.join(",")}`);
  const equivalent = [endpoint("ä"), endpoint("a\u0308")];
  assert.equal(collator.compare(equivalent[0]!.id, equivalent[1]!.id), 0);
  for (const input of [equivalent, [...equivalent].reverse()]) {
    assert.deepEqual(order(input, [], [], "all", now), input);
  }
});

test("secondary pass-rate comparison can cycle even when all ratings match", async () => {
  const order = await loadOracle();
  const scores = ["A", "B", "C"].map((id) => score(id, 75));
  const checked_at = new Date(now - 75 * 60_000 - 1).toISOString();
  const observed = [
    { ...health("A", 9), checked_at, latency_ms: null },
    { ...health("B", 8), checked_at, latency_ms: 10 },
  ];
  // Same Measured bucket: A beats B by pass rate, B beats C by latency,
  // then C beats A by explicit sort order when both latencies are missing.
  const ids = (input: string) => order(Array.from(input, (id) => ({
    ...endpoint(id), sort_order: id === "C" ? -1 : 0,
  })), scores, observed, "all", now).map(({ id }) => id).join("");
  for (const pair of ["AB", "BC", "CA"]) {
    assert.equal(ids(pair), pair);
    assert.equal(ids(Array.from(pair).reverse().join("")), pair);
  }
  assert.equal(ids("ABC"), "ABC");
  assert.equal(ids("BCA"), "BCA");
  assert.equal(ids("CAB"), "CAB");
});
