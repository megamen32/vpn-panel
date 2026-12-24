import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import test from "node:test";
import { plannerBinary } from "./helpers/bez-plan.js";

test("HAOS and OpenAI adapters apply the real shared Rust plans", { timeout: 250_000 }, () => {
  const binary = plannerBinary();
  const runner = [
    "import sys, unittest",
    "suite = unittest.TestSuite()",
    "for pattern in ('test_bez_plan_adapter.py', 'test_haos_shared_engine.py', 'test_openai_shared_engine.py'):",
    "    suite.addTests(unittest.TestLoader().discover('tests', pattern=pattern))",
    "result = unittest.TextTestRunner(verbosity=2).run(suite)",
    "sys.exit(0 if result.wasSuccessful() else 1)",
  ].join("\n");
  const result = spawnSync("python3", ["-c", runner], {
    env: { ...process.env, BEZ_PLAN_BIN: binary }, encoding: "utf8", timeout: 240_000,
    maxBuffer: 1024 * 1024,
  });
  assert.equal(result.status, 0, `real-engine adapter fixtures failed: ${result.error ?? ""}\n${result.stdout}\n${result.stderr}`);
});
