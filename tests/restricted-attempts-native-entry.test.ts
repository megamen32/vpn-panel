import assert from "node:assert/strict";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { test } from "node:test";
import { main, type ProbeAttemptEvidence, type ProbeStatusDocument } from "../src/cli/probe-restricted-services.js";

function sample(attempt: number, reachable: boolean, latencyMs: number | null): ProbeAttemptEvidence {
  return { attempt, reachable, latencyMs, startedAt: "2025-12-20T13:00:00Z", durationMs: 42,
    curlExitCode: reachable ? 0 : 28, httpCode: reachable ? 200 + attempt : null,
    remoteIp: reachable ? "192.0.2.1" : null, error: reachable ? null : `attempt ${attempt} timeout` };
}

async function fixture(planner: string, run: (file: string, probe: () => Promise<void>) => Promise<void>) {
  const temp = await mkdtemp(join(tmpdir(), "bez-restricted-probe-attempts-"));
  const file = join(temp, "status.json");
  const names = { VPN_PANEL_RESTRICTED_ATTEMPTS_PLANNER: planner,
    VPN_PANEL_RESTRICTED_SUMMARY_PLANNER: "",
    VPN_PANEL_INFRA_CONFIG: resolve("config/infrastructure.example.json"),
    VPN_PANEL_RESTRICTED_SERVICES_CATALOG: resolve("vpn-testing/restricted-services.json") };
  const old = Object.fromEntries(Object.keys(names).map((key) => [key, process.env[key]]));
  try {
    Object.assign(process.env, names);
    const cases = [[], [sample(1, false, 16)], [sample(1, false, 16), sample(2, false, 8)],
      [sample(1, true, null), sample(2, true, 3), sample(3, true, 3)],
      [sample(1, false, 2), sample(2, true, 5), sample(3, false, 3)]];
    let row = 0;
    await run(file, () => main(["--no-external", "--lane-concurrency=1", "--output", file], async () =>
      cases[(row++) % cases.length]));
  } finally {
    for (const [key, value] of Object.entries(old)) {
      if (value === undefined) delete process.env[key]; else process.env[key] = value;
    }
    await rm(temp, { recursive: true, force: true });
  }
}

test("actual restricted probe runner does not publish on explicitly missing Rust adjudicator", async () => {
  await fixture(resolve("missing-restricted-attempts-binary"), async (file, probe) => {
    await writeFile(file, "previous");
    await assert.rejects(probe(), /selected Rust restricted attempt planner/);
    assert.equal(await readFile(file, "utf8"), "previous");
  });
});

const binary = process.env.BEZ_RESTRICTED_ATTEMPTS_TEST_BIN;
test("actual fixture runner produces equal status across stable, flaky, down and skipped", { skip: !binary }, async () => {
  const output: unknown[] = [];
  for (const planner of ["", binary!]) {
    await fixture(planner, async (file, probe) => {
      await probe();
      const { generatedAt: _, durationMs: __, ...document } =
        JSON.parse(await readFile(file, "utf8")) as ProbeStatusDocument;
      const lanes = document.rows.flatMap((row) => Object.values(row.lanes));
      assert.deepEqual([...new Set(lanes.map((lane) => lane.stability))].sort(), ["down", "flaky", "skipped", "stable"]);
      assert.ok(lanes.some((lane) => lane.stability === "stable" && lane.httpCode === 202));
      assert.ok(lanes.some((lane) => lane.error === "2/3 attempts failed: attempt 3 timeout"));
      output.push(document);
    });
  }
  assert.deepEqual(output[1], output[0]);
});
