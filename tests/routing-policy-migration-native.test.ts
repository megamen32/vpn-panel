import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { mkdtemp, readFile, readdir, rm, stat, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import test, { type TestContext } from "node:test";
import { gitSourceRepo } from "./git-source.js";

const root = fileURLToPath(new URL("../", import.meta.url));
const binary = process.env.BEZ_TEST_ROUTING_MIGRATION_BIN || process.env.BEZ_PLAN_TEST_BIN;
const golden = JSON.parse(await readFile(new URL("fixtures/routing-policy-migration-golden.json", import.meta.url), "utf8"));

async function fixture(t: TestContext) {
  const dir = await mkdtemp(join(tmpdir(), "bez-routing-migrate-"));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const file = join(dir, "routing.json");
  const original = JSON.stringify({ directDomains: [" Direct.Example.Test. ", " Direct.Example.Test. ", "geo.example.test", "Ä.example.test"],
    vusaProxySuffixes: ["remote.example.test"], proxyDomains: ["vpn.example.test"],
    localProxySuffixes: ["local.example.test"], directSuffixes: null,
    privateMetadata: "sentinel-not-a-real-credential" });
  await writeFile(file, original, { mode: 0o600 });
  return { dir, file, original };
}

function invoke(file: string, write = false, explicit = false) {
  return spawnSync(binary!, ["routing-policy-migrate-file", ...(explicit ? ["--file", file] : []), ...(write ? ["--write"] : [])],
    { cwd: root, env: { PATH: process.env.PATH, ...(explicit ? {} : { VPN_PANEL_SMART_DNS_POLICY: file }) },
      encoding: "utf8", timeout: 15_000 });
}

test("retired TypeScript migration cannot be reached by shipped tools or deployment", () => {
  const retired = "src/cli/" + "migrate-routing-rules" + ".ts";
  assert.equal(existsSync(join(root, retired)), false);
  const refs = spawnSync("git", ["grep", "-l", "-F", retired, "--", "package.json", "scripts", "deploy", ".github", "docs"],
    { cwd: gitSourceRepo(root), encoding: "utf8" });
  assert.equal(refs.status, 1, refs.stderr || refs.stdout);
  assert.equal(refs.stdout, "");
});

test("native routing migration matches original dry report and writes identical golden rules", { skip: !binary }, async (t) => {
  const { dir, file, original } = await fixture(t);
  const dry = invoke(file);
  assert.equal(dry.status, 0, dry.stderr);
  assert.equal(dry.stdout, JSON.stringify({ path: file, ...golden.summary }) + "\n");
  assert.equal(await readFile(file, "utf8"), original);

  const applied = invoke(file, true, true);
  assert.equal(applied.status, 0, applied.stderr);
  assert.equal(applied.stdout, JSON.stringify({ path: file, ...golden.writtenSummary }) + "\n");
  assert.equal((await stat(file)).mode & 0o777, 0o600);
  const saved = await readFile(file, "utf8");
  const parsed = JSON.parse(saved);
  assert.deepEqual(parsed.rules, golden.rules);
  assert.match(parsed.updatedAt, /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/);
  assert.equal(saved, JSON.stringify({ rules: golden.rules, updatedAt: parsed.updatedAt }, null, 2) + "\n");

  const again = invoke(file, true);
  assert.equal(again.status, 0, again.stderr);
  assert.equal(again.stdout, JSON.stringify({ path: file, migrated: false, reason: "rules already present", rules: 7 }) + "\n");
  assert.equal(await readFile(file, "utf8"), saved);
  assert.deepEqual(await readdir(dir), ["routing.json"]);
});

test("invalid and blocked source policies leave bytes and directories unchanged", { skip: !binary }, async (t) => {
  const { dir, file } = await fixture(t);
  for (const [invalid, error] of [
    [JSON.stringify({ blockDomains: ["blocked.example.test"] }), /need an explicit migration decision/],
    ["{", /EOF/],
    ["null", /legacy routing policy object/],
  ] as const) {
    await writeFile(file, invalid);
    const refused = invoke(file, true);
    assert.equal(refused.status, 1);
    assert.equal(refused.stdout, "");
    assert.match(refused.stderr, error);
    assert.equal(await readFile(file, "utf8"), invalid);
    assert.deepEqual(await readdir(dir), ["routing.json"]);
  }
  const missing = invoke(join(dir, "missing"), true);
  assert.equal(missing.status, 1);
  assert.equal(missing.stdout, "");
  assert.deepEqual(await readdir(dir), ["routing.json"]);
});
