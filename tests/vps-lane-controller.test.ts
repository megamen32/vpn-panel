import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";
import { plannerBinary } from "./helpers/bez-plan.ts";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

test("ordered VPS lane adapter uses the real shared planner and verifies Xray effects", {
  skip: process.platform !== "linux" ? "Linux container adapter; pure policy is covered by Rust on every platform" : false,
}, () => {
  // One of the cases compiles the adapter, which takes long on a busy machine.
  const result = spawnSync("go", ["test", "-count=1", "-timeout", "150s", "-p", "2", "controller.go", "tail.go", "controller_test.go"], {
    cwd: path.join(root, "deploy/vps-lane"),
    env: { ...process.env, GOMAXPROCS: "2", BEZ_PLAN_TEST_BIN: plannerBinary() },
    encoding: "utf8", timeout: 300_000, maxBuffer: 8 * 1024 * 1024,
  });
  assert.equal(result.status, 0, `real ordered-lane adapter fixtures failed: ${result.error ?? ""}\n${result.stdout}\n${result.stderr}`);
});
