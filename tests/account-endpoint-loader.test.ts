import assert from "node:assert/strict";
import test from "node:test";
import { fileURLToPath } from "node:url";
import type { DbPool } from "../src/db.js";
import type { EndpointHealth } from "../src/repository.js";
import type { Endpoint } from "../src/types.js";

const now = Date.parse("2026-04-04T12:00:00Z");
const fixtureClient = "fixture-assigned-client";
const endpoint = (
  id: string, order: number, kind: Endpoint["kind"] = "vless-reality", enabled = true,
): Endpoint => ({
  id, label: id, kind, address: "192.0.2.1", port: 443, profile_id: id,
  enabled, sort_order: order, config: {},
});
const health = (
  endpoint_id: string, pass_count: number, fail_count: number, ageMs: number, latency_ms: number,
): EndpointHealth => ({
  endpoint_id, pass_count, fail_count, latency_ms, speed_mbps: null,
  checked_at: new Date(now - ageMs).toISOString(), exit_ip: null, sites: [],
});
const score = (endpoint_id: string, value: number, observations = 22) => ({
  endpoint_id, score: value, effective_observations: observations,
  passed: observations, endpoint_failures: 0, runner_errors: 0,
  telegram_median_ms: null, telegram_p95_ms: null,
});

test("account endpoint loader keeps ranked reserve in All but not Working", async (t) => {
  const prior = process.env.VPN_PANEL_INFRA_CONFIG;
  process.env.VPN_PANEL_INFRA_CONFIG = fileURLToPath(new URL("../config/infrastructure.example.json", import.meta.url));
  try {
    t.mock.method(Date, "now", () => now);
    const { endpointsForClient } = await import("../src/subscriptions.js");
    const assignments = [
      endpoint("failed", 0), endpoint("unknown", 1), endpoint("stale", 2),
      endpoint("future", 3), endpoint("measured-reserve", 4), endpoint("partial-reserve", 5),
      endpoint("quic", 6, "hysteria2"), endpoint("tcp", 7),
      endpoint("disabled", 8, "vless-reality", false),
    ];
    const observed = [
      health("failed", 0, 4, 1_000, 30),
      health("stale", 6, 0, 75 * 60_000 + 1, 150),
      health("future", 4, 1, -1, 120),
      health("partial-reserve", 1, 1, 1_000, 150),
      health("quic", 8, 0, 1_000, 10),
      health("tcp", 8, 0, 75 * 60_000, 140),
      health("disabled", 10, 0, 1_000, 5),
    ];
    const scores = [
      score("tcp", 95), score("quic", 96),
      score("measured-reserve", 50, 20), score("unknown", 100, 19), score("disabled", 100),
    ];
    const calls: string[] = [];
    const pool = {
      async query(sql: string, args: readonly unknown[] = []) {
        if (sql.includes("from client_profiles cp")) {
          assert.deepEqual(args, [fixtureClient]);
          calls.push("assigned");
          return { rows: structuredClone(assignments) };
        }
        if (sql.includes("from endpoint_health")) {
          assert.deepEqual(args, []);
          calls.push("health");
          return { rows: structuredClone(observed) };
        }
        if (sql.includes("with endpoint_results as")) {
          assert.deepEqual(args, [3]);
          calls.push("scores");
          return { rows: structuredClone(scores) };
        }
        assert.fail("account fixture received an unexpected query");
      },
    } as unknown as DbPool;
    const ids = (rows: Endpoint[]) => rows.map((row) => row.id);
    assert.deepEqual(ids(await endpointsForClient(pool, fixtureClient)), [
      "tcp", "quic", "partial-reserve", "measured-reserve", "stale", "future", "unknown", "failed",
    ]);
    assert.deepEqual(ids(await endpointsForClient(pool, fixtureClient, "working")), ["tcp", "quic"]);
    assert.deepEqual(calls, ["assigned", "scores", "health", "assigned", "scores", "health"]);
  } finally {
    if (prior === undefined) delete process.env.VPN_PANEL_INFRA_CONFIG;
    else process.env.VPN_PANEL_INFRA_CONFIG = prior;
  }
});
