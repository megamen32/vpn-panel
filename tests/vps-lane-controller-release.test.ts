import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import test from "node:test";

test("controller-only VPS lane release preserves transport and binds rollback ownership", () => {
  const script = fileURLToPath(new URL("./test_vps_lane_controller_release.py", import.meta.url));
  const result = spawnSync("python3", [script, "-v"], {
    encoding: "utf8",
    timeout: 180_000,
    env: { ...process.env, PYTHONDONTWRITEBYTECODE: "1" },
  });
  assert.ifError(result.error);
  assert.equal(result.status, 0, `${result.stdout}\n${result.stderr}`);
});

test("userspace VPS lane resumes after an overlay generation changes", () => {
  const script = fileURLToPath(new URL("./test_vps_lane_tail_reconcile.py", import.meta.url));
  const result = spawnSync("python3", [script, "-v"], {
    encoding: "utf8",
    timeout: 15_000,
    env: { ...process.env, PYTHONDONTWRITEBYTECODE: "1" },
  });
  assert.ifError(result.error);
  assert.equal(result.status, 0, `${result.stdout}\n${result.stderr}`);
});
