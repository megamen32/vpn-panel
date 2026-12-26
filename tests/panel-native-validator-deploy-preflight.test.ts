import assert from "node:assert/strict";
import { execFileSync, spawnSync, type SpawnSyncReturns } from "node:child_process";
import { createHash } from "node:crypto";
import { copyFileSync, cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { test } from "node:test";
import { gitSourceRepo } from "./git-source.js";

const root = process.cwd();
const binary = process.env.BEZ_PANEL_DEPLOY_PREFLIGHT_PLANNER;
const config = "deploy/server-88/telegram-transparent-lane.json";

async function withRepo(work: (repo: string, run: (script: string, args: string[], artifact: string) => SpawnSyncReturns<string>, observed: () => string) => Promise<void>) {
  const temp = mkdtempSync(join(tmpdir(), "bez-panel-deploy-preflight-"));
  const repo = join(temp, "repo");
  const calls = join(temp, "calls");
  const mocks = join(temp, "bin");
  try {
    execFileSync("git", ["clone", "-s", "--no-checkout", gitSourceRepo(root), repo], { stdio: "ignore" });
    for (const file of [
      "scripts/deploy-all.sh", "scripts/deploy-telegram-transparent-lane.sh",
      "scripts/stage-panel-linux-validator.mjs", "scripts/verify-panel-native-validator.mjs", config,
      "deploy/server-88/telegram-transparent-policy.sh", "deploy/router/telegram-transparent-lane.sh",
      "deploy/router/telegram-transparent-lane.init",
    ]) {
      if (!existsSync(resolve(file))) continue;
      const target = join(repo, file);
      mkdirSync(dirname(target), { recursive: true });
      copyFileSync(resolve(file), target);
    }
    const trapRemote = '#!/bin/sh\nprintf "%s\\n" "$0 $*" >>"$BEZ_MOCK_CALLS"\nexit 97\n';
    mkdirSync(mocks);
    for (const command of ["ssh", "scp", "sudo", "curl", "docker"]) writeFileSync(join(mocks, command), trapRemote, { mode: 0o755 });
    writeFileSync(join(repo, "scripts/verify-router-planner.sh"), trapRemote, { mode: 0o755 });
    writeFileSync(join(mocks, "npm"), '#!/bin/sh\nprintf "npm %s\\n" "$*" >>"$BEZ_MOCK_CALLS"\nexit 0\n', { mode: 0o755 });
    writeFileSync(calls, "");
    const run = (script: string, args: string[], artifact: string) => spawnSync("bash", [join(repo, "scripts", script), ...args], {
      cwd: repo, encoding: "utf8", timeout: 15_000,
      env: { ...process.env, PATH: `${mocks}:${process.env.PATH}`, BEZ_MOCK_CALLS: calls,
        BEZ_PANEL_NATIVE_VALIDATOR_PACKAGE: artifact, TELEGRAM_TPROXY_LIVE_APPROVED: "1" },
    });
    await work(repo, run, () => readFileSync(calls, "utf8"));
  } finally { rmSync(temp, { recursive: true, force: true }); }
}

test("actual Telegram dry-run rejects a configured missing package and does not fall back", async () => {
  await withRepo(async (repo, run, observed) => {
    const result = run("deploy-telegram-transparent-lane.sh", ["--dry-run"], join(repo, "missing"));
    assert.notEqual(result.status, 0, result.stderr);
    assert.match(result.stderr, /native Telegram validator package/);
    assert.equal(result.stdout, "");
    assert.equal(observed(), "");
  });
});

test("selected package is checked before either real apply path, including frozen", async () => {
  await withRepo(async (repo, run, observed) => {
    for (const [script, args] of [
      ["deploy-telegram-transparent-lane.sh", ["--apply"]],
      ["deploy-all.sh", ["vpn2"]],
      ["deploy-all.sh", ["--frozen", "vusa"]],
    ] as const) {
      const result = run(script, [...args], join(repo, "missing"));
      assert.notEqual(result.status, 0, result.stderr);
      assert.match(result.stderr, /native Telegram validator package/);
      assert.equal(observed(), "");
    }
  });
});

test("bare dry-run keeps its legacy command and recovery does not require the package", async () => {
  await withRepo(async (repo, run, observed) => {
    const bare = run("deploy-telegram-transparent-lane.sh", ["--dry-run"], "");
    assert.equal(bare.status, 0, bare.stderr);
    assert.equal(bare.stdout, "Telegram transparent lane: validation-only; no remote changes\n");
    assert.equal(observed(), "npm run --silent validate:telegram-lane\n");
    const rollback = run("deploy-telegram-transparent-lane.sh", ["--rollback"], join(repo, "missing"));
    assert.equal(rollback.status, 97);
    assert.match(observed(), /ssh .*--rollback/);
  });
});

test("both real local preflights accept the verified immutable package and reject tampering", { skip: !binary }, async () => {
  const { stagePanelLinuxValidator } = await import("../scripts/stage-panel-linux-validator.mjs");
  await withRepo(async (repo, run, observed) => {
    const revision = execFileSync("git", ["rev-parse", "HEAD"], { cwd: repo, encoding: "utf8" }).trim();
    const staged = join(repo, "test-stage");
    const artifact = join(staged, "native-panel");
    const digest = createHash("sha256").update(readFileSync(binary!)).digest("hex");
    await stagePanelLinuxValidator({ root: repo, staging: staged, planner: binary!, plannerSha256: digest, revision });

    const all = run("deploy-all.sh", ["--telegram-validator-preflight"], artifact);
    assert.equal(all.status, 0, all.stderr);
    assert.deepEqual(JSON.parse(all.stdout).liveApply, false);
    assert.equal(existsSync(join(repo, "logs")), false);
    const lane = run("deploy-telegram-transparent-lane.sh", ["--dry-run"], artifact);
    assert.equal(lane.status, 0, lane.stderr);
    assert.equal(lane.stdout, "Telegram transparent lane: validation-only; no remote changes\n");
    assert.equal(observed(), "");

    for (const [name, corrupt, error] of [
      ["stale", (dir: string) => {
        const f = join(dir, "planner-receipt.json"); const receipt = JSON.parse(readFileSync(f, "utf8"));
        writeFileSync(f, JSON.stringify({ ...receipt, sourceRevision: "0".repeat(40) }));
      }, /release revision does not match/],
      ["binary", (dir: string) => writeFileSync(join(dir, "bin/bez-plan"), "different binary"), /SHA-256 mismatch/],
      ["config", (dir: string) => writeFileSync(join(dir, config), "{}"), /packaged lane config does not match/],
    ] as const) {
      const bad = join(repo, name);
      cpSync(artifact, bad, { recursive: true });
      corrupt(bad);
      const rejected = run("deploy-all.sh", ["--telegram-validator-preflight"], bad);
      assert.notEqual(rejected.status, 0);
      assert.equal(rejected.stdout, "");
      assert.match(rejected.stderr, error);
      const laneRejected = run("deploy-telegram-transparent-lane.sh", ["--apply"], bad);
      assert.notEqual(laneRejected.status, 0);
      assert.match(laneRejected.stderr, error);
      assert.equal(observed(), "");
    }
    const localConfig = join(repo, config);
    const original = readFileSync(localConfig, "utf8");
    writeFileSync(localConfig, original + "\n");
    const mismatchedSource = run("deploy-all.sh", ["--telegram-validator-preflight"], artifact);
    assert.match(mismatchedSource.stderr, /configuration differs from the requested release/);
    assert.notEqual(mismatchedSource.status, 0);
    assert.equal(observed(), "");
    writeFileSync(localConfig, original);

    const verifiedApply = run("deploy-telegram-transparent-lane.sh", ["--apply"], artifact);
    assert.equal(verifiedApply.status, 97, verifiedApply.stderr);
    assert.match(observed(), /verify-router-planner\.sh root@/);
    assert.doesNotMatch(observed(), /(?:ssh|scp|sudo|npm) /);
  });
});
