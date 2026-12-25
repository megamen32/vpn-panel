import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

const run = (output: string, planner: string) => spawnSync(process.execPath, [
  "--import", "tsx", "src/cli/probe-restricted-services.ts", "--no-probe", "--no-external", "--output", output,
], { encoding: "utf8", env: { ...process.env, VPN_PANEL_RESTRICTED_SUMMARY_PLANNER: planner,
  VPN_PANEL_RESTRICTED_SERVICES_CATALOG: "vpn-testing/restricted-services.json" } });

test("restricted probe CLI fails closed if explicitly selected planner cannot start", () => {
  const temp = mkdtempSync(join(tmpdir(), "bez-restricted-test-"));
  try {
    const output = join(temp, "status.json");
    writeFileSync(output, "previous");
    const result = run(output, join(temp, "missing"));
    assert.equal(result.status, 1, result.stderr);
    assert.equal(readFileSync(output, "utf8"), "previous");
  } finally { rmSync(temp, { recursive: true, force: true }); }
});

const binary = process.env.BEZ_RESTRICTED_TEST_BIN;
test("real CLI with all IO probes disabled matches the legacy output model", { skip: !binary }, () => {
  const temp = mkdtempSync(join(tmpdir(), "bez-restricted-parity-"));
  try {
    const outputs = ["", binary!].map((planner, index) => {
      const file = join(temp, `status-${index}.json`);
      const result = run(file, planner);
      assert.equal(result.status, 0, result.stderr);
      const { generatedAt: _, durationMs: __, ...document } = JSON.parse(readFileSync(file, "utf8"));
      return document;
    });
    assert.ok(Object.values(outputs[1].summary).length);
    assert.deepEqual(outputs[1], outputs[0]);
  } finally { rmSync(temp, { recursive: true, force: true }); }
});
