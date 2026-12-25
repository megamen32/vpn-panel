import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import test, { type TestContext } from "node:test";

const cli = fileURLToPath(new URL("../scripts/reconcile-vps-registry.mjs", import.meta.url));

function fixture(t: TestContext) {
  const cwd = mkdtempSync(join(tmpdir(), "bezvpn-vps-fixture-"));
  t.after(() => rmSync(cwd, { force: true, recursive: true }));
  mkdirSync(join(cwd, "deploy"));
  const fleet = {
    vpn2: { endpoint: "de-synthetic", address: "192.0.2.1", domain: "de.example.test",
      transport: { port: 4443 }, clientRoute: { address: "192.0.2.9", port: 33443, sni: "relay.example.test", via: "finland" } },
    vusa: { endpoint: "us-synthetic", address: "192.0.2.2", domain: "us.example.test", vpsId: "us-fixture" },
    finland: { endpoint: "fi-synthetic", address: "192.0.2.3", domain: "fi.example.test",
      transport: { port: 3443, sni: "transport.example.test" } },
  };
  writeFileSync(join(cwd, "deploy", "vpn-fleet.json"), JSON.stringify(fleet));
  const path = join(cwd, "secure.fixture.json");
  const initial = {
    nodes: [
      { id: "us-synthetic", address: "192.0.2.2", port: "24443", sni: "us.example.test",
        query: { sni: "us.example.test" }, exit_vps_id: "us-fixture" },
      { id: "de-synthetic", address: "192.0.2.1", port: 4443, query: { alpn: "h3" }, credential: "sentinel-not-a-real-credential" },
      { id: "unmanaged", custom: true },
      { id: "fi-synthetic", address: "192.0.2.3", port: 3443, sni: "transport.example.test",
        query: { sni: 7 }, exit_vps_id: "finland-helsinki" },
    ],
  };
  const saved = JSON.stringify(initial, null, 2) + "\n";
  writeFileSync(path, saved);
  return { cwd, path, saved, initial };
}

function invoke({ cwd, path }: ReturnType<typeof fixture>, planner?: string, args: string[] = []) {
  const env: NodeJS.ProcessEnv = { ...process.env, VPN_PANEL_SECURE_CONFIG: path };
  delete env.VPN_PANEL_VPS_RECONCILE_PLANNER;
  if (planner) env.VPN_PANEL_VPS_RECONCILE_PLANNER = planner;
  return spawnSync(process.execPath, [cli, ...args], { cwd, env, encoding: "utf8", timeout: 10000 });
}

test("actually selected failed native registry planner preserves the existing file", (t) => {
  const f = fixture(t);
  const result = invoke(f, join(f.cwd, "not-installed"), ["--apply"]);
  assert.notEqual(result.status, 0, result.stderr);
  assert.match(result.stderr, /native VPS registry planner/i);
  assert.equal(readFileSync(f.path, "utf8"), f.saved);
});

test("native registry verified through real dry-run and temporary-file apply", (t) => {
  const planner = process.env.BEZ_TEST_VPS_RECONCILE_BIN;
  if (!planner) return t.skip("set BEZ_TEST_VPS_RECONCILE_BIN to the exact Rust planner");
  const f = fixture(t);
  const legacy = invoke(f);
  assert.equal(legacy.status, 0, legacy.stderr);
  const native = invoke(f, planner);
  assert.equal(native.status, 0, native.stderr);
  assert.equal(native.stdout, legacy.stdout);
  const { changes } = JSON.parse(native.stdout) as { changes: Array<{
    endpoint: string; changed: boolean; via: string | null; after: { address: string };
  }> };
  assert.deepEqual(changes.map(({ endpoint, changed }) => [endpoint, changed]), [
    ["de-synthetic", true], ["us-synthetic", false], ["fi-synthetic", true],
  ]);
  assert.equal(changes[0].via, "finland");
  assert.equal(changes[0].after.address, "192.0.2.9");
  assert.equal(readFileSync(f.path, "utf8"), f.saved);
  const updated = invoke(f, planner, ["--apply"]);
  assert.equal(updated.status, 0, updated.stderr);
  const { nodes } = JSON.parse(readFileSync(f.path, "utf8"));
  assert.deepEqual(nodes[0], f.initial.nodes[0]); // Equivalent string port was not rewritten.
  assert.deepEqual(nodes[2], f.initial.nodes[2]);
  assert.equal(nodes[1].credential, f.initial.nodes[1].credential);
  assert.deepEqual(nodes[1].query, { alpn: "h3", sni: "relay.example.test" });
  assert.equal(nodes[3].query.sni, "transport.example.test");
  assert.ok(JSON.parse(invoke(f, planner).stdout).changes.every(({ changed }: { changed: boolean }) => !changed));
});
