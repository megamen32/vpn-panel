import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { test } from "node:test";

const binary = process.env.BEZ_PANEL_LINUX_FIXTURE_PLANNER;
const config = "deploy/server-88/telegram-transparent-lane.json";

function checkCleanPackage(packageDir: string) {
  const scratch = mkdtempSync(join(tmpdir(), "bez-actual-linux-panel-"));
  const clean = join(scratch, "native-panel");
  try {
    cpSync(packageDir, clean, { recursive: true });
    const check = () => spawnSync("npm", ["run", "--silent", "validate:telegram-lane"], {
      cwd: clean, encoding: "utf8",
    });
    const legacy = spawnSync("npm", ["run", "--silent", "validate:telegram-lane"], {
      encoding: "utf8", env: { ...process.env, VPN_PANEL_TELEGRAM_VALIDATOR: "" },
    });
    assert.equal(legacy.status, 0, legacy.stderr);
    const native = check();
    assert.equal(native.status, 0, native.stderr);
    assert.equal(native.stdout, legacy.stdout);
    assert.equal(native.stderr, "");

    writeFileSync(join(clean, config), "broken JSON");
    const malformed = check();
    assert.equal(malformed.status, 1, malformed.stderr);
    assert.equal(malformed.stdout, "");
    assert.match(malformed.stderr, /invalid lane config JSON/);
    rmSync(join(clean, "bin/bez-plan"));
    const missing = check();
    assert.notEqual(missing.status, 0);
    assert.equal(missing.stdout, "");
    assert.match(missing.stderr, /bez-plan.*not found/);
  } finally { rmSync(scratch, { recursive: true, force: true }); }
}

test("Linux panel build stages a verified planner and the package runs its own npm entry", {
  skip: process.platform !== "linux" || !binary,
}, () => {
  const relative = ".tmp/panel-linux-telegram-package-fixture";
  mkdirSync(".tmp", { recursive: true });
  const dir = mkdtempSync(relative + "-");
  const packageDir = join(dir, "dist/native-panel");
  const revision = execFileSync("git", ["rev-parse", "HEAD"], { encoding: "utf8" }).trim();
  const sha256 = createHash("sha256").update(readFileSync(binary!)).digest("hex");
  const build = (digest: string, commit = revision, planner = binary!) => spawnSync("npm", [
    "run", "--silent", "build:panel-linux", "--", "--outDir", join(dir, "dist"),
    "--planner", planner, "--planner-sha256", digest, "--revision", commit,
  ], { encoding: "utf8", timeout: 80_000 });
  try {
    const packaged = build(sha256);
    assert.equal(packaged.status, 0, packaged.stderr);
    assert.ok(existsSync(join(packageDir, "bin/bez-plan")));
    const receipt = readFileSync(join(packageDir, "planner-receipt.json"), "utf8");
    const configSha = createHash("sha256").update(readFileSync(config)).digest("hex");
    assert.deepEqual(JSON.parse(receipt), { schema: "bez.panel-planner.v1", sourceRevision: revision,
      architecture: process.arch, plannerSha256: sha256, configurationSha256: configSha });

    const rejected = build("0".repeat(64));
    assert.notEqual(rejected.status, 0);
    assert.match(rejected.stderr, /planner SHA-256 mismatch/);
    const wrongCommit = build(sha256, "1".repeat(40));
    assert.notEqual(wrongCommit.status, 0);
    assert.match(wrongCommit.stderr, /requested release revision.*checkout/);
    const stale = process.env.BEZ_PANEL_LINUX_FIXTURE_STALE_PLANNER;
    if (stale) {
      const staleSha = createHash("sha256").update(readFileSync(stale)).digest("hex");
      const wrongIdentity = build(staleSha, revision, stale);
      assert.notEqual(wrongIdentity.status, 0);
      assert.match(wrongIdentity.stderr, /planner identity does not match/);
    }
    assert.equal(readFileSync(join(packageDir, "planner-receipt.json"), "utf8"), receipt);

    checkCleanPackage(packageDir);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test("public Linux CI packages and accepts the already-built shared planner without a second build", () => {
  const workflow = readFileSync(".github/workflows/ci.yml", "utf8");
  assert.match(workflow, /if: \$\{\{ github\.event\.repository\.private == false \}\}/);
  assert.match(workflow, /npm run build:panel-linux --/);
  assert.match(workflow, /BEZ_PANEL_LINUX_FIXTURE_PACKAGE:/);
  assert.match(workflow, /BEZ_REQUIRE_PANEL_LINUX_PACKAGE: "1"/);
  assert.equal((workflow.match(/cargo build /g) ?? []).length, 1);
});


function checkActualDeployPreflights(packageDir: string) {
  const scratch = mkdtempSync(join(tmpdir(), "bez-shared-linux-panel-"));
  const packagePath = resolve(packageDir);
  const policy = join(scratch, "policy.json");
  const output = join(scratch, "openwrt-domains");
  const fakes = join(scratch, "fakes");
  const calls = join(scratch, "unexpected-calls");
  try {
    mkdirSync(fakes);
    writeFileSync(calls, "");
    writeFileSync(policy, JSON.stringify({ rules: [{
      id: "shared-package-fixture", text: "shared-package.example.test", match: "exact",
      through: ["vpn2"], conditions: ["internalDns"],
    }] }));
    for (const command of ["ssh", "scp", "sudo", "curl", "nslookup", "docker", "npm", "rsync"]) {
      writeFileSync(join(fakes, command),
        '#!/bin/sh\nprintf "%s\\n" "$0" >>"$BEZ_UNEXPECTED_CALLS"\nexit 91\n',
        { mode: 0o700 });
    }
    const env = {
      ...process.env, PATH: fakes + ":" + process.env.PATH, BEZ_UNEXPECTED_CALLS: calls,
      BEZ_PANEL_NATIVE_VALIDATOR_PACKAGE: packagePath, BEZ_PANEL_NATIVE_OPENWRT_PACKAGE: packagePath,
      VPN_PANEL_SMART_DNS_POLICY: policy, VPN_PANEL_OPENWRT_PLANNER: "",
      VPN_PANEL_INFRA_CONFIG: resolve("config/infrastructure.example.json"),
    };
    const preflight = (script: string, ...args: string[]) =>
      spawnSync("bash", [script, ...args], { encoding: "utf8", timeout: 20_000, env });

    const telegram = preflight("scripts/deploy-telegram-transparent-lane.sh", "--dry-run");
    assert.equal(telegram.status, 0, telegram.stderr);
    assert.equal(telegram.stdout, "Telegram transparent lane: validation-only; no remote changes\n");
    const aggregate = preflight("scripts/deploy-all.sh", "--telegram-validator-preflight");
    assert.equal(aggregate.status, 0, aggregate.stderr);
    assert.equal(JSON.parse(aggregate.stdout).liveApply, false);

    const legacy = spawnSync(process.execPath, ["--import", "tsx", "src/cli/render-openwrt-smart-dns.ts"],
      { encoding: "utf8", timeout: 20_000, env });
    assert.equal(legacy.status, 0, legacy.stderr);
    assert.match(legacy.stdout, /^shared-package\.example\.test$/m);
    const openwrt = preflight("scripts/deploy-router-transparent-smart-edge.sh", "--openwrt-render-preflight", output);
    assert.equal(openwrt.status, 0, openwrt.stderr);
    assert.equal(readFileSync(output, "utf8"), legacy.stdout);
    assert.equal(readFileSync(calls, "utf8"), "");
  } finally { rmSync(scratch, { recursive: true, force: true }); }
}

const ciPackage = process.env.BEZ_PANEL_LINUX_FIXTURE_PACKAGE;
const requireCiPackage = process.env.BEZ_REQUIRE_PANEL_LINUX_PACKAGE === "1";
test("existing CI-built Linux package", { skip: !ciPackage && !requireCiPackage }, () => {
  assert.ok(ciPackage, "expected the existing CI-built Linux package directory");
  const receipt = JSON.parse(readFileSync(join(ciPackage, "planner-receipt.json"), "utf8"));
  const revision = execFileSync("git", ["rev-parse", "HEAD"], { encoding: "utf8" }).trim();
  assert.equal(receipt.schema, "bez.panel-planner.v1");
  assert.equal(receipt.sourceRevision, revision);
  assert.equal(receipt.architecture, process.arch);
  const bytes = (file: string) => createHash("sha256").update(readFileSync(join(ciPackage, file))).digest("hex");
  assert.equal(bytes("bin/bez-plan"), receipt.plannerSha256);
  assert.equal(bytes(config), receipt.configurationSha256);
  const identity = spawnSync(join(ciPackage, "bin/bez-plan"), ["engine-version", "--json"], { encoding: "utf8" });
  assert.equal(identity.status, 0, identity.stderr);
  assert.equal(JSON.parse(identity.stdout).source_revision, revision);
  checkCleanPackage(ciPackage);
  checkActualDeployPreflights(ciPackage);
  assert.equal(bytes("bin/bez-plan"), receipt.plannerSha256);
  assert.equal(bytes(config), receipt.configurationSha256);
  assert.deepEqual(JSON.parse(readFileSync(join(ciPackage, "planner-receipt.json"), "utf8")), receipt);
});
