import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { test } from "node:test";

const binary = process.env.BEZ_POLICY_EXPORT_TEST_BIN || process.env.BEZ_PLAN_TEST_BIN;
const cli = "src/cli/export-smart-dns-policy.ts";

test("native saved policy exporter reproduces the actual legacy document and revision bytes", { skip: !binary }, async (t) => {
  const temp = await mkdtemp(join(tmpdir(), "bez-policy-native-export-"));
  t.after(() => rm(temp, { recursive: true, force: true }));
  const file = join(temp, "policy.json");
  const environment = join(temp, "env-policy.json");
  await writeFile(environment, JSON.stringify({ rules: [{
    id: "env-only", text: "env-only.example.test", match: "exact",
    through: ["vpn2"], conditions: ["internalDns"],
  }] }));
  const env = {
    ...process.env, VPN_PANEL_SMART_DNS_POLICY: environment,
    VPN_PANEL_INFRA_CONFIG: resolve("config/infrastructure.example.json"),
  };
  const existing = (...args: string[]) => spawnSync(process.execPath, ["--import", "tsx", cli, ...args],
    { encoding: "utf8", timeout: 15_000, env });
  const native = (...args: string[]) => spawnSync(binary!, ["smart-dns-policy-export-file", ...args],
    { encoding: "utf8", timeout: 15_000, env });

  for (const saved of [
    { revision: "invented", updatedAt: "2030-01-02T03:04:05.000Z", rules: [
      { id: "unicode", text: "a.example.test", match: "suffix", through: ["vpn2", "vusa"],
        conditions: ["internalDns", "externalDns", "vpn"] },
      { id: "lan", text: "chatgpt.com", match: "suffix", through: ["vpn2"], conditions: ["internalDns"] },
      { id: "direct", text: "direct.example.test", match: "exact", through: ["direct"], conditions: ["internalDns"] },
    ] },
    { localProxyDomains: ["legacy.example.test"], directSuffixes: ["direct.example.test"] },
  ]) {
    await writeFile(file, JSON.stringify(saved));
    const expected = existing("--file", file);
    const actual = native("--file", file);
    assert.equal(expected.status, 0, expected.stderr);
    assert.equal(actual.status, 0, actual.stderr);
    assert.equal(actual.stderr, "");
    assert.equal(actual.stdout, expected.stdout);
    assert.doesNotMatch(actual.stdout, /env-only|invented/);
    const revision = native("--file", file, "--revision");
    assert.equal(revision.status, 0, revision.stderr);
    assert.equal(revision.stdout, existing("--revision", "--file", file).stdout);
    assert.equal(revision.stdout, JSON.parse(actual.stdout).revision + "\n");
  }
  assert.equal(native("--revision").stdout, existing("--revision").stdout);
  await mkdir(join(temp, "directory"));
  for (const path of [join(temp, "missing"), join(temp, "directory"), file]) {
    if (path === file) await writeFile(file, "{broken");
    const result = native("--file", path);
    assert.notEqual(result.status, 0);
    assert.equal(result.stdout, "");
    assert.notEqual(existing("--file", path).status, 0);
  }
});
