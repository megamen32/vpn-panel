import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import test from "node:test";
import { plannerBinary } from "./helpers/bez-plan.js";

for (const script of ["tests/test_proxy5_auto_gateway.py", "tests/test_geo_gateway_adapter.py",
                     "tests/test_telegram_gateway_adapter.py", "tests/test_geo_autoheal_deploy.py"]) {
  test(`gateway adapter regression: ${script}`, { timeout: 250_000 }, () => {
    const result = spawnSync("python3", [script], {
      env: { ...process.env, BEZ_AUTOHEAL_ENGINE: plannerBinary() },
      encoding: "utf8", timeout: 60_000, maxBuffer: 1024 * 1024,
    });
    assert.equal(result.status, 0, `${result.stdout}\n${result.stderr}`);
  });
}
