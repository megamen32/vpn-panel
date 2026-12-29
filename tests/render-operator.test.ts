import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import test from "node:test";

test("the deployment tree is built from the public files and the private values", () => {
  const run = spawnSync("python3", ["tests/test_render_operator.py"], { encoding: "utf8", timeout: 60_000 });
  assert.equal(run.status, 0, run.stderr);
});
