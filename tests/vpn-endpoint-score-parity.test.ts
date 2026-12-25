import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import type { DbPool } from "../src/db.js";
import { endpointScore, getVpnTestEndpointScores } from "../src/vpn-test-telemetry.js";

const number = (value: string) => value === "-" ? null : Number(value);

test("server endpoint-score API projection agrees with shared Rust contract", async () => {
  const csv = await readFile(new URL("../rust/bez-autoheal/fixtures/server-endpoint-scores.tsv", import.meta.url), "utf8");
  const cases = csv.trimEnd().split("\n").slice(1).map((line) => {
    const [id, reliability, passed, effective, failures, errors, median, p95, score] = line.split("\t");
    const row = {
      endpoint_id: id, score: reliability === "-" ? null : reliability, // pg numeric may be text
      passed: Number(passed), effective_observations: Number(effective), endpoint_failures: Number(failures),
      runner_errors: Number(errors), telegram_median_ms: number(median), telegram_p95_ms: number(p95),
    };
    return {
      row,
      expected: {
        endpointId: id, score: number(score), passed: Number(passed), effectiveObservations: Number(effective),
        endpointFailures: Number(failures), runnerErrors: Number(errors), telegramMedianMs: number(median),
        telegramP95Ms: number(p95),
      },
    };
  });
  const calls: unknown[] = [];
  const pool = { query: async (sql: string, params: unknown) => {
    calls.push(params);
    assert.match(sql, /order by score desc nulls last, endpoint_id/);
    return { rows: cases.map(({ row }) => row) };
  } } as unknown as DbPool;
  assert.deepEqual(await getVpnTestEndpointScores(pool, 5), cases.map(({ expected }) => expected));
  assert.deepEqual(calls, [[5]]);
  const planner = process.env.BEZ_TEST_ENDPOINT_SCORE_BIN;
  if (planner) {
    assert.deepEqual(await getVpnTestEndpointScores(pool, 5, planner), cases.map(({ expected }) => expected));
    assert.deepEqual(calls, [[5], [5]]);
  }
  const empty = { query: async () => ({ rows: [] }) } as unknown as DbPool;
  assert.deepEqual(await getVpnTestEndpointScores(empty), []);
});

test("nonfinite values retain the established raw score and JSON boundary", () => {
  assert.equal(endpointScore(null, NaN), null);
  assert.ok(Number.isNaN(endpointScore(NaN, null)));
  assert.ok(Number.isNaN(endpointScore(90, NaN)));
  assert.equal(endpointScore(Infinity, null), Infinity);
  assert.equal(endpointScore(90, Infinity), 31.5);
  assert.equal(endpointScore(90, -Infinity), 90);
  assert.equal(JSON.stringify([endpointScore(NaN, null), endpointScore(Infinity, null)]), "[null,null]");
});

test("server score adapter honors an explicitly selected native planner without silent fallback", async () => {
  const calls: unknown[] = [];
  const pool = { query: async (_sql: string, params: unknown) => {
    calls.push(params);
    return { rows: [{ endpoint_id: "fixture", score: "90", passed: 9, effective_observations: 10,
      endpoint_failures: 1, runner_errors: 0, telegram_median_ms: 420, telegram_p95_ms: 650 }] };
  } } as unknown as DbPool;
  const before = process.env.VPN_PANEL_ENDPOINT_SCORE_PLANNER;
  process.env.VPN_PANEL_ENDPOINT_SCORE_PLANNER = "/dev/null/bez-plan";
  try {
    await assert.rejects(getVpnTestEndpointScores(pool, 5), /native endpoint score planner failed/);
    assert.deepEqual(calls, [[5]]);
  } finally {
    if (before === undefined) delete process.env.VPN_PANEL_ENDPOINT_SCORE_PLANNER;
    else process.env.VPN_PANEL_ENDPOINT_SCORE_PLANNER = before;
  }
});
