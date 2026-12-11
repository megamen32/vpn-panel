import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import test from "node:test";

test("Tailscale Smart gateway preserves other routes and rejects stale restores", { skip: process.platform !== "linux" }, () => {
  const result = spawnSync("python3", ["-B", "tests/test_tailscale_smart_gateway.py"], {
    cwd: process.cwd(), encoding: "utf8", timeout: 30_000,
  });
  assert.equal(result.error, undefined);
  assert.equal(result.status, 0, result.stdout + result.stderr);
});
