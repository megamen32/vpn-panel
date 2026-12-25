import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmod, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import test, { type TestContext } from "node:test";

const cli = "src/cli/render-vpn-test-plan.ts";
const native = process.env.BEZ_BENCHMARK_TEST_BIN;
const seed = {
  nodes: [
    { id: "de-direct", label: "DE", address: "de.example.test", port: 443, public_key: "fixture-SECRET" },
    { id: "smart-us-relay-mobile", address: "mobile.example.test", port: 443 },
    { id: "full-us-relay", address: "full.example.test", port: 443 },
    { id: "fi-hysteria2", enabled: false, kind: "hysteria2", address: "fi.example.test", port: 24443 },
  ],
  server_configs: { "regional-relays": { us_tcp_socks_address: " 203.0.113.8 ", proxy5_us_auto_enabled: true } },
  vps_list: [
    { id: "fixture-de", label: "Germany", host: "192.0.2.31", password: "fixture-SECRET" },
    { id: "fixture-us", label: "USA", host: "198.51.100.41" },
  ],
};

async function fixture(t: TestContext) {
  const dir = await mkdtemp(join(tmpdir(), "bez-benchmark-native-"));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const secure = join(dir, "secure.json");
  const template = join(dir, "template.json");
  await writeFile(secure, JSON.stringify(seed), { mode: 0o600 });
  await writeFile(template, JSON.stringify({ custom: [1, 2], endpointExpectations: { prior: {} } }));
  return { dir, secure, template };
}

function run(files: Awaited<ReturnType<typeof fixture>>, planner: string, output: string) {
  return spawnSync(process.execPath, ["--import", "tsx", cli, output, files.template], {
    encoding: "utf8",
    env: { ...process.env, DATABASE_URL: "fixture-db-SECRET", VPN_PANEL_SECURE_CONFIG: files.secure,
      VPN_PANEL_BENCHMARK_PLANNER: planner, VPN_PANEL_INFRA_CONFIG: resolve("config/infrastructure.example.json") },
    timeout: 20_000,
  });
}

test("actual benchmark CLI delegates to native without exporting the secure config or environment",
  { skip: process.platform === "win32" }, async (t) => {
    const files = await fixture(t);
    const planner = join(files.dir, "fake-planner");
    const resultPath = join(files.dir, "result.json");
    await writeFile(planner, `#!${process.execPath}
const fs = require("node:fs");
const [command, ...args] = process.argv.slice(2);
if (command !== "benchmark-test-plan" || process.env.DATABASE_URL || process.env.VPN_PANEL_SECURE_CONFIG) process.exit(10);
const flags = args[0] === "--lookups" ? args.slice(1) : args;
if (flags[0] !== "--fixture") process.exit(11);
const raw = fs.readFileSync(flags[1], "utf8");
const fixture = JSON.parse(raw);
if (raw.includes("fixture-SECRET") || raw.includes("192.0.2.31") && args[0] === "--lookups" ||
    fixture.nodes.some(node => Object.keys(node).some(k => !["id","label","kind","address","port","enabled"].includes(k)))) process.exit(12);
if (args[0] === "--lookups") {
  process.stdout.write('[{"index":0,"host":"germany"}]\\n');
} else {
  if (fixture.resolvedIpv4ByNode["0"] !== "192.0.2.31") process.exit(13);
  if (fs.readFileSync(flags[3], "utf8") !== "{}") process.exit(14);
  fs.writeFileSync(flags[2], '{"schemaVersion":1,"generatedFrom":"secure.json:nodes","endpointCatalog":[{"id":"native-proof"}],"endpointExpectations":{}}');
}
`);
    await chmod(planner, 0o700);
    const result = run(files, planner, resultPath);
    assert.equal(result.status, 0, result.stderr);
    const plan = JSON.parse(await readFile(resultPath, "utf8"));
    assert.deepEqual(plan.custom, [1, 2]);
    assert.deepEqual(plan.endpointCatalog, [{ id: "native-proof" }]);
  });

test("explicit benchmark native failure leaves the prior plan unchanged", async (t) => {
  const files = await fixture(t);
  const output = join(files.dir, "result.json");
  await writeFile(output, "previous plan\n");
  const result = run(files, join(files.dir, "missing-planner"), output);
  assert.notEqual(result.status, 0, result.stdout);
  assert.equal(await readFile(output, "utf8"), "previous plan\n");
});

test("actual native and legacy benchmark CLI produce equivalent plans", { skip: !native }, async (t) => {
  const files = await fixture(t);
  const oldPath = join(files.dir, "old.json");
  const nextPath = join(files.dir, "native.json");
  const old = run(files, "", oldPath);
  const next = run(files, native!, nextPath);
  assert.equal(old.status, 0, old.stderr);
  assert.equal(next.status, 0, next.stderr);
  const rendered = JSON.parse(await readFile(nextPath, "utf8"));
  assert.deepEqual(rendered, JSON.parse(await readFile(oldPath, "utf8")));
  assert.deepEqual(rendered.endpointExpectations["smart-us-relay-mobile"], { mode: "smart", region: "US" });
  assert.equal(rendered.endpointExpectations["full-us-relay"].exitIp, "203.0.113.8");
});
