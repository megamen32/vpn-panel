import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmod, mkdtemp, readFile, readdir, rm, stat, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

const cli = "src/cli/render-openwrt-smart-dns.ts";
const policy = JSON.stringify({ rules: [
  { id: "z", text: "z.example", match: "suffix", through: ["vusa", "vpn2"], conditions: ["internalDns", "vpn"] },
  { id: "a", text: "a.example", match: "exact", through: ["vpn2"], conditions: ["internalDns"] },
  { id: "dupe", text: "a.example", match: "suffix", through: ["vusa"], conditions: ["internalDns"] },
  { id: "direct", text: "direct.example", match: "exact", through: ["direct"], conditions: ["internalDns"] },
  { id: "external", text: "external.example", match: "exact", through: ["vpn2"], conditions: ["externalDns"] },
] });
const realPlanner = process.env.BEZ_OPENWRT_NATIVE_TEST_BIN || process.env.BEZ_PLAN_TEST_BIN;

function run(policyPath: string, planner: string, ...args: string[]) {
  return spawnSync(process.execPath, ["--import", "tsx", cli, ...args], {
    encoding: "utf8",
    env: { ...process.env, VPN_PANEL_SMART_DNS_POLICY: policyPath, VPN_PANEL_OPENWRT_PLANNER: planner },
    timeout: 15_000,
  });
}

async function fixture(t: { after(callback: () => Promise<void>): void }) {
  const dir = await mkdtemp(join(tmpdir(), "bez-openwrt-native-"));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const policyPath = join(dir, "policy.json");
  await writeFile(policyPath, policy);
  return { dir, policyPath };
}

test("actual OpenWrt CLI takes the explicit planner and passes normalized policy as JSON", { skip: process.platform === "win32" }, async (t) => {
  const { dir, policyPath } = await fixture(t);
  const planner = join(dir, "planner");
  await writeFile(planner, `#!${process.execPath}
const fs = require("node:fs");
const input = JSON.parse(fs.readFileSync(0, "utf8"));
if (process.argv.slice(2).join(" ") !== "openwrt-dns-rules --json" ||
    input.schemaVersion !== 1 || !input.rules.find((rule) => rule.text === "z.example")) process.exit(14);
process.stdout.write("native.example\\n");
`);
  await chmod(planner, 0o700);
  const result = run(policyPath, planner);
  assert.equal(result.status, 0, result.stderr);
  assert.equal(result.stdout, "native.example\n");
});

test("selected planner failure does not overwrite the published candidate", async (t) => {
  const { dir, policyPath } = await fixture(t);
  const output = join(dir, "candidate");
  await writeFile(output, "previous.example\n");
  const result = run(policyPath, join(dir, "missing-planner"), "--output", output);
  assert.notEqual(result.status, 0, result.stdout);
  assert.equal(await readFile(output, "utf8"), "previous.example\n");
});

test("Rust and TypeScript produce byte-identical actual CLI output", { skip: !realPlanner }, async (t) => {
  const { policyPath } = await fixture(t);
  const old = run(policyPath, "");
  const native = run(policyPath, realPlanner!);
  assert.equal(old.status, 0, old.stderr);
  assert.equal(native.status, 0, native.stderr);
  assert.equal(native.stdout, old.stdout);
});

test("standalone native render consumes the actual normalized OpenWrt request and publishes atomically", {
  skip: !realPlanner || process.platform === "win32",
}, async (t) => {
  const { dir, policyPath } = await fixture(t);
  const input = join(dir, "normalized.json");
  const capture = join(dir, "capture");
  await writeFile(capture, `#!${process.execPath}
const fs = require("node:fs");
fs.writeFileSync(${JSON.stringify(input)}, fs.readFileSync(0));
process.stdout.write("\\n");
`, { mode: 0o700 });
  const extracted = run(policyPath, capture);
  assert.equal(extracted.status, 0, extracted.stderr);
  const legacy = run(policyPath, "");
  const stdio = spawnSync(realPlanner!, ["openwrt-dns-rules", "--json"], { input: await readFile(input), encoding: "utf8" });
  assert.equal(legacy.status, 0, legacy.stderr);
  assert.equal(stdio.status, 0, stdio.stderr);
  assert.equal(stdio.stdout, legacy.stdout);

  const native = (...args: string[]) => spawnSync(realPlanner!, ["openwrt-dns-rules-file", "--file", input, ...args],
    { encoding: "utf8", timeout: 15_000 });
  const dry = native();
  assert.equal(dry.status, 0, dry.stderr);
  assert.equal(dry.stdout, legacy.stdout);

  const output = join(dir, "nested", "rules");
  const first = native("--output", output);
  assert.equal(first.status, 0, first.stderr);
  assert.match(first.stdout, /^Rendered /);
  assert.equal(await readFile(output, "utf8"), legacy.stdout);
  const published = await stat(output);
  const second = native("--output", output);
  assert.equal(second.status, 0, second.stderr);
  assert.match(second.stdout, /^Unchanged /);
  assert.equal((await stat(output)).ino, published.ino);
  assert.equal((await stat(output)).mtimeMs, published.mtimeMs);
  assert.deepEqual(await readdir(join(dir, "nested")), ["rules"]);

  const valid = await readFile(input, "utf8");
  await writeFile(input, valid.replace('"schemaVersion":1', '"schemaVersion":2'));
  const invalid = native("--output", output);
  assert.equal(invalid.status, 1, invalid.stderr);
  assert.equal(invalid.stdout, "");
  assert.match(invalid.stderr, /unsupported OpenWrt DNS rule schema version/);
  assert.equal(await readFile(output, "utf8"), legacy.stdout);
  assert.deepEqual(await readdir(join(dir, "nested")), ["rules"]);

  await writeFile(input, valid);
  const alias = native("--output", input);
  assert.equal(alias.status, 1, alias.stderr);
  assert.match(alias.stderr, /must not replace the input/);
  assert.equal(await readFile(input, "utf8"), valid);
});

test("native offline command renders saved typed and legacy policy like the existing CLI", { skip: !realPlanner }, async (t) => {
  const { dir, policyPath } = await fixture(t);
  const protectedPolicy = "deploy/smartdns/protected-policy.json";
  const openAiPolicy = "deploy/haos/transparent-smart-edge-addon/rootfs/etc/transparent-smart-edge/openai-us-policy.json";
  const output = join(dir, "nested", "candidate");
  const args = ["openwrt-dns-policy-file", "--policy", policyPath,
    "--protected-policy", protectedPolicy, "--openai-lan-policy", openAiPolicy];
  const native = (...extra: string[]) => spawnSync(realPlanner!, [...args, ...extra], {
    encoding: "utf8", timeout: 15_000,
  });
  const ai = JSON.parse(await readFile(openAiPolicy, "utf8")).suffixes[0];
  const guarded = JSON.parse(await readFile(protectedPolicy, "utf8")).proxyOnlySuffixes[0];
  const typed = JSON.parse(policy);
  typed.rules.push(
    { id: "guard", text: "override." + guarded, match: "exact", through: ["vusa"], conditions: ["internalDns"] },
    { id: "ai", text: "sub." + ai, match: "exact", through: ["direct"], conditions: ["internalDns"] },
    { id: "obsolete", text: "old-policy.example.test", match: "suffix", through: ["vusa"], conditions: ["internalDns"] },
  );
  for (const saved of [typed, { localProxyDomains: ["legacy.example.test"], directSuffixes: ["direct.example.test"] }]) {
    await writeFile(policyPath, JSON.stringify(saved));
    const legacy = run(policyPath, "");
    assert.equal(legacy.status, 0, legacy.stderr);
    const projected = native();
    assert.equal(projected.status, 0, projected.stderr);
    assert.equal(projected.stderr, "");
    assert.equal(projected.stdout, legacy.stdout);
    assert.ok(!projected.stdout.includes("override." + guarded));
    const written = native("--output", output);
    assert.equal(written.status, 0, written.stderr);
    assert.equal(await readFile(output, "utf8"), legacy.stdout);
  }
  const bytes = await readFile(output);
  const unchanged = await stat(output);
  const repeat = native("--output", output);
  assert.equal(repeat.status, 0, repeat.stderr);
  assert.equal((await stat(output)).ino, unchanged.ino);
  assert.equal((await stat(output)).mtimeMs, unchanged.mtimeMs);
  const alias = native("--output", policyPath);
  assert.notEqual(alias.status, 0);
  assert.match(alias.stderr, /must not replace/);
  const missingAuthority = [...args.slice(0, -1), join(dir, "missing")];
  const invalid = spawnSync(realPlanner!, [...missingAuthority, "--output", output], {
    encoding: "utf8", timeout: 15_000,
  });
  assert.notEqual(invalid.status, 0);
  assert.equal(invalid.stdout, "");
  await rm(policyPath);
  const absent = native("--output", output);
  assert.notEqual(absent.status, 0);
  assert.equal(absent.stdout, "");
  assert.deepEqual(await readFile(output), bytes);
});
