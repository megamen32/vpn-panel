import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { test } from "node:test";

const cli = resolve("src/cli/validate-telegram-transparent-lane.ts");
const tsx = import.meta.resolve("tsx");
const fixture = readFileSync("deploy/server-88/telegram-transparent-lane.json", "utf8");

function run(content: string, planner: string) {
  const temp = mkdtempSync(join(tmpdir(), "bez-telegram-validation-"));
  try {
    mkdirSync(join(temp, "deploy/server-88"), { recursive: true });
    writeFileSync(join(temp, "deploy/server-88/telegram-transparent-lane.json"), content);
    return spawnSync(process.execPath, ["--import", tsx, cli], {
      cwd: temp, encoding: "utf8", env: { ...process.env, VPN_PANEL_TELEGRAM_VALIDATOR: planner },
    });
  } finally { rmSync(temp, { recursive: true, force: true }); }
}

test("actual validator CLI does not silently bypass an explicit missing Rust selection", () => {
  const result = run(fixture, cli + ".missing-executable");
  assert.notEqual(result.status, 0);
  assert.equal(result.stdout, "");
});

const binary = process.env.BEZ_TELEGRAM_VALIDATION_BIN;
test("Rust and legacy CLI validation agree on report and reject unsafe or malformed fixtures", { skip: !binary }, () => {
  const a = run(fixture, "");
  const b = run(fixture, binary!);
  assert.equal(a.status, 0, a.stderr);
  assert.equal(b.status, 0, b.stderr);
  assert.deepEqual(JSON.parse(b.stdout), JSON.parse(a.stdout));
  const invalid = [
    (x: any) => { x.deployment.liveApply = true; },
    (x: any) => { x.ipSet.ipv6 = [x.ipSet.ipv4[0]]; },
    (x: any) => { x.rollback.steps = []; },
    (x: any) => { x.tproxy.kernelRequirements = null; },
  ];
  for (const change of invalid) {
    const config = JSON.parse(fixture);
    change(config);
    for (const planner of ["", binary!]) {
      const result = run(JSON.stringify(config), planner);
      assert.notEqual(result.status, 0);
      assert.equal(result.stdout, "");
    }
  }
});

function nativeFile(content: string | null) {
  const temp = mkdtempSync(join(tmpdir(), "bez-telegram-native-file-"));
  try {
    mkdirSync(join(temp, "deploy/server-88"), { recursive: true });
    if (content !== null) writeFileSync(join(temp, "deploy/server-88/telegram-transparent-lane.json"), content);
    return spawnSync(binary!, ["telegram-lane-validation-file"], { cwd: temp, encoding: "utf8" });
  } finally { rmSync(temp, { recursive: true, force: true }); }
}

test("standalone native validator reads the canonical file and writes the exact legacy report", { skip: !binary }, () => {
  const legacy = run(fixture, "");
  const native = nativeFile(fixture);
  assert.equal(legacy.status, 0, legacy.stderr);
  assert.equal(native.status, legacy.status, native.stderr);
  assert.equal(native.stdout, legacy.stdout);
  assert.equal(native.stderr, legacy.stderr);
});

test("standalone native validator rejects live config, missing files and malformed JSON without a report", { skip: !binary }, () => {
  const unsafe = JSON.parse(fixture);
  unsafe.deployment.liveApply = true;
  const legacy = run(JSON.stringify(unsafe), "");
  const native = nativeFile(JSON.stringify(unsafe));
  assert.equal(legacy.status, 1, legacy.stderr);
  assert.equal(native.status, legacy.status, native.stderr);
  assert.equal(native.stdout, legacy.stdout);
  assert.match(legacy.stderr, /liveApply must remain false/);
  assert.match(native.stderr, /live application.*disabled/);
  for (const [content, diagnostic] of [[null, /cannot read lane config/], ["{", /invalid lane config JSON/],
    [" ".repeat(65_537), /exceeds 64 KiB/]] as const) {
    const failure = nativeFile(content);
    assert.equal(failure.status, 1, failure.stderr);
    assert.equal(failure.stdout, "");
    assert.match(failure.stderr, diagnostic);
  }
});

const packaged = process.env.BEZ_PANEL_PACKAGED_TELEGRAM_PLAN;
const expectedRevision = process.env.BEZ_PANEL_PACKAGED_TELEGRAM_REVISION;
test("clean Linux panel package runs Telegram validation through a stamped prebuilt Rust binary only", {
  skip: !packaged || process.platform !== "linux",
}, () => {
  assert.match(expectedRevision ?? "", /^[0-9a-f]{40}$/);
  const temp = mkdtempSync(join(tmpdir(), "bez-telegram-packaged-panel-"));
  const planner = join(temp, "bin/bez-plan");
  try {
    mkdirSync(join(temp, "bin"));
    mkdirSync(join(temp, "deploy/server-88"), { recursive: true });
    copyFileSync(packaged!, planner);
    writeFileSync(join(temp, "deploy/server-88/telegram-transparent-lane.json"), fixture);
    writeFileSync(join(temp, "package.json"), JSON.stringify({
      private: true, scripts: { "validate:telegram-lane": "./bin/bez-plan telegram-lane-validation-file" },
    }));

    const identity = spawnSync(planner, ["engine-version", "--json"], { cwd: temp, encoding: "utf8" });
    assert.equal(identity.status, 0, identity.stderr);
    assert.equal(JSON.parse(identity.stdout).source_revision, expectedRevision);
    const legacy = run(fixture, "");
    assert.equal(legacy.status, 0, legacy.stderr);
    const invoke = () => spawnSync("npm", ["run", "--silent", "validate:telegram-lane"], { cwd: temp, encoding: "utf8" });
    const native = invoke();
    assert.equal(native.status, legacy.status, native.stderr);
    assert.equal(native.stdout, legacy.stdout);
    assert.equal(native.stderr, "");

    rmSync(planner);
    const missing = invoke();
    assert.notEqual(missing.status, 0);
    assert.equal(missing.stdout, "");
    assert.match(missing.stderr, /bez-plan.*not found/);
  } finally { rmSync(temp, { recursive: true, force: true }); }
});
