import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

test("Linux CI verifies the same locked planner executable in the registry operator fixture", () => {
  const workflow = readFileSync(new URL("../.github/workflows/ci.yml", import.meta.url), "utf8");
  const build = workflow.indexOf('cargo build --locked --manifest-path rust/bez-autoheal/Cargo.toml -p bez-plan');
  const normal = workflow.indexOf("run: npm test");
  const gate = workflow.indexOf("name: Verify the registry operator with the CI-built planner");
  assert.ok(build >= 0 && normal > build && gate > normal);
  const step = workflow.slice(gate).split("\n      - name: ")[0];
  assert.match(step, /test -x "\$BEZ_PLAN_TEST_BIN"/);
  assert.ok(step.includes('case "$BEZ_PLAN_TEST_BIN" in /*)'));
  assert.match(step, /sha256sum "\$BEZ_PLAN_TEST_BIN"/);
  assert.match(step, /BEZ_REGISTRY_FIXTURE_PLANNER="\$BEZ_PLAN_TEST_BIN" node --import tsx --test tests\/reconcile-vps-registry-owner-fixture\.test\.ts/);
  assert.match(step, /BEZ_SOURCE_COMMIT/);
  assert.match(step, /GITHUB_RUN_ID/);
});
