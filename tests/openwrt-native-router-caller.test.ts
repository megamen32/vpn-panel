import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { createHash } from "node:crypto";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import test from "node:test";

const script = "scripts/deploy-router-transparent-smart-edge.sh";
const supported = process.platform === "linux" && process.getuid?.() !== 0;

test("standalone native render preflight fails without selection before running any host tools", { skip: !supported }, async (t) => {
  const dir = await mkdtemp(join(tmpdir(), "bez-openwrt-no-selection-"));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const bin = join(dir, "bin");
  await mkdir(bin);
  for (const cmd of ["ssh", "scp", "sudo", "curl", "nslookup"]) {
    await writeFile(join(bin, cmd), "#!/bin/sh\necho UNEXPECTED-HOST-TOOL >&2\nexit 99\n", { mode: 0o700 });
  }
  const result = spawnSync("bash", [script, "--openwrt-render-preflight", join(dir, "output")], {
    encoding: "utf8", env: { ...process.env, PATH: bin + ":" + process.env.PATH, BEZ_PANEL_NATIVE_OPENWRT_PACKAGE: "" },
  });
  assert.equal(result.status, 2, result.stderr);
  assert.match(result.stderr, /requires BEZ_PANEL_NATIVE_OPENWRT_PACKAGE/);
  assert.doesNotMatch(result.stderr, /UNEXPECTED-HOST-TOOL/);
});

const stagedBinary = process.env.BEZ_OPENWRT_PACKAGE_TEST_BIN;
const rollbackPath = "/root/vpn-panel-transparent-smart-edge/backups/test-fixture";

async function fakeEffects(t: { after(f: () => Promise<void>): void }) {
  const temp = await mkdtemp(join(tmpdir(), "bez-openwrt-router-"));
  t.after(() => rm(temp, { recursive: true, force: true }));
  const bin = join(temp, "bin");
  const calls = join(temp, "calls");
  const uploaded = join(temp, "uploaded");
  await mkdir(bin);
  await writeFile(calls, "");
  const fakes = {
    ssh: `printf 'ssh %s\\n' "$*" >>"$CALLS"
case "$*" in *--public-alias-apply*) echo 'applied backup=${rollbackPath}' ;; esac`,
    scp: `echo scp >>"$CALLS"
test "$#" -eq 5
cat "$4" >"$UPLOADED"`,
    sudo: '',
    nslookup: `echo nslookup >>"$CALLS"
case "$1" in chatgpt.com) a=203.0.113.1;; *) a=192.0.2.4;; esac
printf 'Name: %s\\nAddress: %s\\n' "$1" "$a"`,
    curl: `echo curl >>"$CALLS"
case "$*" in *generate_204*) printf 204;; *) printf 200;; esac`,
  };
  fakes.sudo = `echo sudo >>"$CALLS"
test "$#" -eq 5 && test "$1" = -n && test "$4" = --output
case "$2/$3" in */node_modules/.bin/tsx/*/src/cli/render-openwrt-smart-dns.ts) ;; *) exit 99;; esac
printf 'legacy.example.test\\n' >"$5"`;
  for (const [command, code] of Object.entries(fakes)) {
    await writeFile(join(bin, command), "#!/bin/sh\nset -eu\n" + code + "\n", { mode: 0o700 });
  }
  return {
    temp, calls, uploaded,
    invoke: (selection: Record<string, string>, ...args: string[]) => spawnSync("bash", [script, ...args], {
      encoding: "utf8", timeout: 25_000,
      env: {
        ...process.env, PATH: bin + ":" + process.env.PATH,
        BEZ_PANEL_NATIVE_OPENWRT_PACKAGE: "", VPN_PANEL_SMART_DNS_POLICY: "",
        LAN_SMART_EDGE_ROUTER: "fixture", CALLS: calls, UPLOADED: uploaded, ...selection,
      },
    }),
  };
}

test("unselected standalone apply still renders under the existing sudo command and rollback needs no package", { skip: !supported }, async (t) => {
  const f = await fakeEffects(t);
  const old = f.invoke({}, "--apply");
  assert.equal(old.status, 0, old.stderr);
  assert.equal(await readFile(f.uploaded, "utf8"), "legacy.example.test\n");
  assert.match(await readFile(f.calls, "utf8"), /^ssh .*--public-alias-check[^]*--public-alias-apply[^]*\nsudo\n[^]*\nscp\n/);

  await writeFile(f.calls, "");
  const rollback = f.invoke({ BEZ_PANEL_NATIVE_OPENWRT_PACKAGE: join(f.temp, "missing") }, "--rollback", rollbackPath);
  assert.equal(rollback.status, 0, rollback.stderr);
  assert.match(await readFile(f.calls, "utf8"), /^ssh .*--rollback[^\n]*\n$/);
});

test("explicitly selected bad package fails before any apply effects", { skip: !supported }, async (t) => {
  const f = await fakeEffects(t);
  const policy = join(f.temp, "policy.json");
  await writeFile(policy, '{"rules":[]}');
  const denied = f.invoke({ BEZ_PANEL_NATIVE_OPENWRT_PACKAGE: join(f.temp, "missing"), VPN_PANEL_SMART_DNS_POLICY: policy }, "--apply");
  assert.notEqual(denied.status, 0, denied.stdout);
  assert.match(denied.stderr, /native OpenWrt package/);
  assert.equal(await readFile(f.calls, "utf8"), "");
});

test("exact Linux panel package renders scratch preflight and supplies actual apply upload without sudo", { skip: !supported || !stagedBinary }, async (t) => {
  const f = await fakeEffects(t);
  const policy = join(f.temp, "policy.json");
  const output = join(f.temp, "candidate");
  await writeFile(policy, '{"rules":[{"id":"test","text":"openwrt-fixture.example.test","match":"exact","through":["vpn2"],"conditions":["internalDns"]}]}');
  const root = resolve(".");
  const revision = execFileSync("git", ["rev-parse", "HEAD"], { encoding: "utf8" }).trim();
  const planner = resolve(stagedBinary!);
  const plannerSha256 = createHash("sha256").update(await readFile(planner)).digest("hex");
  const { stagePanelLinuxValidator } = await import("../scripts/stage-panel-linux-validator.mjs");
  await stagePanelLinuxValidator({ root, staging: f.temp, planner, plannerSha256, revision });
  const selected = {
    BEZ_PANEL_NATIVE_OPENWRT_PACKAGE: join(f.temp, "native-panel"),
    VPN_PANEL_SMART_DNS_POLICY: policy,
  };
  const expected = execFileSync(planner, [
    "openwrt-dns-policy-file", "--policy", policy,
    "--protected-policy", "deploy/smartdns/protected-policy.json",
    "--openai-lan-policy", "deploy/haos/transparent-smart-edge-addon/rootfs/etc/transparent-smart-edge/openai-us-policy.json",
  ], { encoding: "utf8" });
  const preflight = f.invoke(selected, "--openwrt-render-preflight", output);
  assert.equal(preflight.status, 0, preflight.stderr);
  assert.equal(await readFile(f.calls, "utf8"), "");
  assert.equal(await readFile(output, "utf8"), expected);
  const apply = f.invoke(selected, "--apply");
  assert.equal(apply.status, 0, apply.stderr);
  assert.equal(await readFile(f.uploaded, "utf8"), expected);
  assert.doesNotMatch(await readFile(f.calls, "utf8"), /^sudo$/m);

  const receiptPath = join(selected.BEZ_PANEL_NATIVE_OPENWRT_PACKAGE, "planner-receipt.json");
  const receipt = JSON.parse(await readFile(receiptPath, "utf8"));
  receipt.sourceRevision = "0".repeat(40);
  await writeFile(receiptPath, JSON.stringify(receipt));
  await writeFile(f.calls, "");
  const stale = f.invoke(selected, "--openwrt-render-preflight", output);
  assert.notEqual(stale.status, 0);
  assert.match(stale.stderr, /requested release revision does not match/);
  assert.equal(await readFile(output, "utf8"), expected);
  assert.equal(await readFile(f.calls, "utf8"), "");
});
