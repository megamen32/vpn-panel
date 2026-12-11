import assert from "node:assert/strict";
import { mkdtemp, rm, writeFile, mkdir } from "node:fs/promises";
import { join } from "node:path";
import test from "node:test";
import { runLocalVpnTestMatrix } from "../src/local-vpn-test-runner.js";

test("runs the selected matrix locally with arguments in environment", async () => {
  await mkdir(".tmp", { recursive: true });
  const dir = await mkdtemp(".tmp/local-matrix-test-");
  try {
    const script = join(dir, "matrix.sh");
    await writeFile(script, 'printf "%s|%s|%s|%s|%s" "$PROFILE" "$TARGETS" "$ENDPOINTS" "$CHECKS" "$DIAGNOSTIC_SUBSCRIPTION"\n');
    const result = await runLocalVpnTestMatrix({
      scriptPath: script, profile: "quick", targets: ["lan-server44"],
      endpoints: ["smart-de-relay", "full-de-relay"], checks: ["telegram"],
      env: {}, timeoutMs: 3000,
    });
    assert.equal(result, "quick|lan-server44|smart-de-relay,full-de-relay|telegram|1");
  } finally { await rm(dir, { recursive: true, force: true }); }
});

test("reports runner failure", async () => {
  await assert.rejects(runLocalVpnTestMatrix({
    scriptPath: "/does/not/exist", profile: "quick", targets: ["lan-server44"],
    env: {}, timeoutMs: 3000,
  }));
});
