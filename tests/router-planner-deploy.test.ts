import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import test from "node:test";
import { plannerBinary } from "./helpers/bez-plan.ts";

test("router planner release binds the real executable, helper and receipt through CAS and rollback", { timeout: 250_000 }, () => {
  const result = spawnSync("python3", ["tests/test_router_planner_deploy.py", "-v"], {
    env: { ...process.env, BEZ_PLAN_BIN: plannerBinary(), PYTHONDONTWRITEBYTECODE: "1" },
    encoding: "utf8", timeout: 240_000, maxBuffer: 1024 * 1024,
  });
  assert.equal(result.status, 0, `router release fixtures failed: ${result.error ?? ""}\n${result.stdout}\n${result.stderr}`);
});
