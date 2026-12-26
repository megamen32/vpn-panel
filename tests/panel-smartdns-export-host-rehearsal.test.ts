import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { copyFileSync, cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { test } from "node:test";
import { gitSourceRepo } from "./git-source.js";

const launcher = "scripts/run-packaged-smart-dns-export.mjs";
const verifier = "scripts/stage-panel-linux-validator.mjs";
const protectedPolicy = "deploy/smartdns/protected-policy.json";
const openAiPolicy = "deploy/haos/transparent-smart-edge-addon/rootfs/etc/transparent-smart-edge/openai-us-policy.json";
const laneConfig = "deploy/server-88/telegram-transparent-lane.json";

function spawn(root: string, policy: string, ...args: string[]) {
  return spawnSync(process.execPath, [join(root, launcher), ...args], {
    cwd: tmpdir(), encoding: "utf8", timeout: 15_000,
    env: {
      ...process.env, VPN_PANEL_SMART_DNS_POLICY: policy,
      BEZ_PANEL_NATIVE_VALIDATOR_PACKAGE: "untrusted-relative-path",
    },
  });
}

function installFixture(temp: string, root: string, packagePath?: string) {
  execFileSync("git", ["clone", "-s", "--no-checkout", gitSourceRepo(resolve(".")), root], { stdio: "ignore" });
  execFileSync("git", ["checkout", "HEAD", "--", protectedPolicy, openAiPolicy, laneConfig], { cwd: root });
  for (const file of [launcher, verifier]) {
    const target = join(root, file);
    mkdirSync(dirname(target), { recursive: true });
    if (existsSync(file)) copyFileSync(file, target);
  }
  if (packagePath) {
    const pending = mkdtempSync(join(root, ".dist-pending-"));
    cpSync(packagePath, join(pending, "native-panel"), { recursive: true });
    renameSync(pending, join(root, "dist"));
  }
  const policy = join(temp, "saved-policy.json");
  if (!existsSync(policy)) writeFileSync(policy, '{"rules":[{"id":"fixture","text":"fixture.example.test","match":"exact","through":["vpn2"],"conditions":["internalDns"]}]}');
  return policy;
}

test("fixed host exporter refuses an unstaged package and ignores ad hoc package environment", { skip: process.platform !== "linux" }, () => {
  const temp = mkdtempSync(join(tmpdir(), "bez-export-host-missing-"));
  try {
    const root = join(temp, "checkout");
    const policy = installFixture(temp, root);
    const result = spawn(root, policy, "--revision");
    assert.notEqual(result.status, 0);
    assert.equal(result.stdout, "");
    assert.match(result.stderr, /verified native panel package is not provisioned/);
  } finally { rmSync(temp, { recursive: true, force: true }); }
});

const produced = process.env.BEZ_POLICY_HOST_REHEARSAL_PACKAGE;

function policySourceRead(host: string, policy: string, revision = false) {
  const mockSsh = join(dirname(host), "fake-policy-ssh.mjs");
  if (!existsSync(mockSsh)) writeFileSync(mockSsh, `
    import { spawnSync } from "node:child_process";
    import { join } from "node:path";
    const [host, script, policy, mode] = process.argv.slice(2);
    const read = spawnSync(process.execPath, [join(host, script), "--file", policy,
      ...(mode === "revision" ? ["--revision"] : [])],
      { cwd: host, encoding: "utf8", env: {} });
    process.stdout.write(read.stdout ?? "");
    process.stderr.write(read.stderr ?? "");
    process.exitCode = read.status ?? 1;
  `);
  return spawnSync(process.execPath, [mockSsh, host, launcher, policy, revision ? "revision" : "json"], {
    cwd: tmpdir(), encoding: "utf8", timeout: 20_000,
  });
}

function assertRejected(result: ReturnType<typeof spawn>, reason: RegExp) {
  assert.notEqual(result.status, 0, result.stdout);
  assert.equal(result.stdout, "");
  assert.match(result.stderr, reason);
}

test("one produced panel package is staged in the policy source and operator roots before verified use", {
  skip: process.platform !== "linux" || !produced,
}, () => {
  const scratch = mkdtempSync(join(tmpdir(), "bez-export-host-pair-"));
  try {
    const source = join(scratch, "policy-source");
    const operator = join(scratch, "operator");
    const policy = installFixture(scratch, source, produced);
    installFixture(scratch, operator, produced);
    const productionReceipt = readFileSync(join(produced!, "planner-receipt.json"));

    const remotePolicy = policySourceRead(source, policy);
    assert.equal(remotePolicy.status, 0, remotePolicy.stderr);
    const remoteRevision = policySourceRead(source, policy, true);
    assert.equal(remoteRevision.status, 0, remoteRevision.stderr);
    const standbyPolicy = spawn(operator, policy, "--file", policy);
    assert.equal(standbyPolicy.status, 0, standbyPolicy.stderr);
    const failoverRevision = spawn(operator, policy, "--revision");
    assert.equal(failoverRevision.status, 0, failoverRevision.stderr);
    assert.equal(remotePolicy.stdout, standbyPolicy.stdout);
    assert.equal(remoteRevision.stdout, failoverRevision.stdout);

    const legacy = spawnSync(process.execPath, ["--import", "tsx", "src/cli/export-smart-dns-policy.ts", "--file", policy], {
      encoding: "utf8", timeout: 15_000, env: {
        ...process.env, VPN_PANEL_INFRA_CONFIG: resolve("config/infrastructure.example.json"),
      },
    });
    assert.equal(legacy.status, 0, legacy.stderr);
    assert.equal(legacy.stdout, remotePolicy.stdout);
    const revision = JSON.parse(remotePolicy.stdout).revision + "\n";
    assert.equal(remoteRevision.stdout, revision);

    const standbyScript = readFileSync("scripts/deploy-server44-smart-edge-standby.sh", "utf8");
    const liveGuard = standbyScript.match(/^assert_current_policy_revision\(\) \{\n[\s\S]*?^\}/m)?.[0];
    assert.ok(liveGuard);
    const nativeGuard = liveGuard.replace('"$root/node_modules/.bin/tsx"', '"$fixture_node"');
    assert.notEqual(nativeGuard, liveGuard);
    const guardedEffect = join(scratch, "would-apply");
    const applyPrepared = () => spawnSync("bash", ["-c", nativeGuard +
      '\nassert_current_policy_revision && printf applied > "$fixture_effect"'], {
      cwd: operator, encoding: "utf8", timeout: 20_000,
      env: {
        ...process.env, fixture_node: process.execPath, fixture_effect: guardedEffect,
        VPN_PANEL_SMART_DNS_POLICY: policy, policy_exporter: join(operator, launcher),
        policy_revision: revision.trim(),
      },
    });
    assert.equal(applyPrepared().status, 0);
    rmSync(guardedEffect);
    writeFileSync(policy, '{"rules":[{"id":"changed","text":"changed.example.test","match":"exact","through":["vpn2"],"conditions":["internalDns"]}]}');
    assertRejected(applyPrepared(), /changed during candidate preparation/);
    assert.equal(existsSync(guardedEffect), false);

    const authority = join(source, protectedPolicy);
    const trusted = readFileSync(authority);
    writeFileSync(authority, Buffer.concat([trusted, Buffer.from("\n")]));
    assertRejected(policySourceRead(source, policy), /authority file differs/);
    writeFileSync(authority, trusted);
    rmSync(join(operator, openAiPolicy));
    assertRejected(spawn(operator, policy, "--revision"), /ENOENT/);
    copyFileSync(openAiPolicy, join(operator, openAiPolicy));
    assertRejected(spawn(operator, policy, "--package", "dist/native-panel"), /expected only/);

    const receiptPath = join(operator, "dist/native-panel/planner-receipt.json");
    const receipt = JSON.parse(readFileSync(receiptPath, "utf8"));
    receipt.sourceRevision = "0".repeat(40);
    writeFileSync(receiptPath, JSON.stringify(receipt));
    assertRejected(spawn(operator, policy, "--revision"), /release revision does not match/);
    const dir = join(operator, "dist", "native-panel");
    rmSync(dir, { recursive: true, force: true });
    symlinkSync(produced!, dir);
    assertRejected(spawn(operator, policy, "--revision"), /not provisioned/);
    assert.deepEqual(readFileSync(join(produced!, "planner-receipt.json")), productionReceipt);
  } finally { rmSync(scratch, { recursive: true, force: true }); }
});
