import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { parse } from "yaml";

const workflow = (name: string) => parse(readFileSync(new URL("../.github/workflows/" + name, import.meta.url), "utf8"));
const prLanes = {
  "ci.yml": ["node"],
  "bez-android.yml": ["application"],
  "bez-native-linux.yml": ["native"],
  "bez-native-macos.yml": ["update"],
  "bez-rust-autoheal.yml": ["check", "panel"],
  "bez-nanokvm-panel.yml": ["package"],
  "build-haos-addon.yaml": ["build"],
};
const localLanes = {
  android: "bez-android.yml", linux: "bez-native-linux.yml", macos: "bez-native-macos.yml",
  windows: "bez-native-windows.yml", autoheal: "bez-rust-autoheal.yml",
  windowsVpn: "bez-windows-vpn.yml", nanokvm: "bez-nanokvm-panel.yml",
  safety: "public-safety.yml", expiry: "remove-after.yml",
};

test("a single standing workflow checks all lanes before recording the tree as tested", () => {
  const standing = workflow("integration-ci.yml");
  assert.equal(standing.name, "Standing integration CI");
  assert.deepEqual(standing.on, { push: { branches: ["integration"] } });
  assert.equal(standing.concurrency["cancel-in-progress"], false);
  assert.deepEqual(standing.permissions, { contents: "read", actions: "read" });
  for (const [lane, file] of Object.entries(localLanes)) {
    assert.equal(standing.jobs[lane].uses, "./.github/workflows/" + file);
    const called = workflow(file);
    assert.ok(Object.hasOwn(called.on, "workflow_call"), file);
    assert.ok(!called.concurrency.group.includes("github.workflow"), file + ": called concurrency must not cancel siblings");
    assert.ok(!Object.hasOwn(standing.jobs[lane], "secrets"), file);
  }
  const receipt = standing.jobs.checks;
  assert.equal(receipt.uses, "megamen32/agent-herder/.github/workflows/project-ci.yml@d9cc856cd15cb905b42fcb23c0e24bbd99bd7305");
  assert.deepEqual([...receipt.needs].sort(), [...Object.keys(localLanes), "haos"].sort());
  assert.equal(receipt.with.short, "bash scripts/check-public-ci.sh");
  assert.equal(receipt.with.node, "22");
  assert.equal(receipt.with.runner, '"ubuntu-24.04"');
});

test("heavy same-repo PR jobs are skipped while fork and off-mode routes retain original triggers", () => {
  const gate = "github.event_name != 'pull_request' || github.event.pull_request.head.repo.full_name != github.repository || vars.INTEGRATION_CI == 'off'";
  for (const [file, jobs] of Object.entries(prLanes)) {
    const old = workflow(file);
    assert.ok(Object.hasOwn(old.on, "pull_request"), file);
    assert.ok(Object.hasOwn(old.on, "workflow_dispatch"), file);
    if (file !== "bez-nanokvm-panel.yml") assert.deepEqual(old.on.push.branches, ["main"], file);
    for (const job of jobs) {
      assert.ok(old.jobs[job].if.includes("(" + gate + ")"), file + "/" + job);
    }
  }
  const native = workflow("bez-native-linux.yml");
  assert.equal(native.jobs["sign-in"].needs, "native");
  assert.equal(workflow("ci.yml").jobs.node.name, "Node 22 tests and build");
  const script = readFileSync(new URL("../scripts/check-public-ci.sh", import.meta.url), "utf8");
  for (const required of ["npm ci", "npm run test:serial", "npm run build", "rustup toolchain install 1.82.0", "cargo build --locked --manifest-path rust/bez-autoheal/Cargo.toml -p bez-plan", "ripgrep", "BEZ_PWSH", "BEZ_PLAN_TEST_BIN"]) {
    assert.ok(script.includes(required), required);
  }
  const { scripts } = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));
  assert.match(script, /^npm run test:serial$/m);
  assert.equal(scripts["test:serial"], "tsx --test --test-concurrency=1 tests/*.test.ts");
  assert.equal(scripts["test:serial"], scripts.test.replace("--test-concurrency=4", "--test-concurrency=1"));
});

test("public safety and expiry still check every PR, and the integration checks its actual main-based delta", () => {
  const safety = workflow("public-safety.yml");
  const expiry = workflow("remove-after.yml");
  assert.equal(safety.jobs["added-lines"].name, "No keys or private addresses");
  assert.equal(expiry.jobs.marks.name, "No code past its date");
  assert.equal(safety.jobs["added-lines"].if, "github.event.action != 'closed'");
  assert.equal(expiry.jobs.marks.if, "github.event.action != 'closed'");
  assert.ok(expiry.on.schedule.length);
  assert.ok(safety.jobs["added-lines"].steps.some((step: { run?: string }) => step.run?.includes("git merge-base HEAD origin/main")));
});

test("integration validates the same HAOS build without publication or write authority", () => {
  const standing = workflow("integration-ci.yml");
  const original = workflow("build-haos-addon.yaml");
  const use = "./.github/actions/validate-haos";
  assert.ok(original.jobs.build.steps.some((step: { uses?: string }) => step.uses === use));
  assert.ok(standing.jobs.haos.steps.some((step: { uses?: string }) => step.uses === use));
  assert.equal(original.jobs.build.name, "Validate aarch64 image");
  assert.equal(original.jobs.publish.name, "Publish explicitly requested HAOS release");
  assert.match(original.jobs.publish.if, /github.event_name == 'workflow_dispatch'.*inputs.publish.*github.ref == 'refs\/heads\/main'/);
  assert.equal(original.jobs.publish.permissions.packages, "write");
  assert.deepEqual(standing.jobs.haos.permissions ?? standing.permissions, standing.permissions);
  const action = parse(readFileSync(new URL("../.github/actions/validate-haos/action.yml", import.meta.url), "utf8"));
  const build = action.runs.steps.find((step: { uses?: string }) => step.uses?.includes("home-assistant/builder"));
  assert.equal(build.with.push, "false");
  assert.equal(build.with["container-registry-password"], "");
  assert.equal(action.outputs.version.value, "${{ steps.version.outputs.version }}");
});
