import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import test from "node:test";

for (const script of ["tests/test_telegram_gateway_adapter.py", "tests/test_geo_autoheal_deploy.py"]) {
  test(`gateway adapter regression: ${script}`, { timeout: 30_000 }, () => {
    const result = spawnSync("python3", [script], { encoding: "utf8", timeout: 25_000 });
    assert.equal(result.status, 0, `${result.stdout}\n${result.stderr}`);
  });
}
