import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import test from "node:test";

test("a change with a private address or a real value is refused", () => {
  const run = spawnSync("python3", ["tests/test_public_safety.py"], { encoding: "utf8", timeout: 60_000 });
  assert.equal(run.status, 0, run.stderr);
});
