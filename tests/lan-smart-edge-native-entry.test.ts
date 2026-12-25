import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { test } from "node:test";

const fixture = {
  log: { loglevel: "error" },
  inbounds: [
    { tag: "other", listen: "198.51.100.1" }, null,
    { tag: "in-lan-smart-tls", port: 443, settings: { name: "fixture" } },
    { tag: "in-lan-smart-http", port: 80 },
  ],
  outbounds: [{ tag: "fixture", protocol: "freedom" }],
  routing: { rules: [] },
};

function run(planner: string, input: unknown = fixture, address = "192.0.2.1") {
  const temp = mkdtempSync(join(tmpdir(), "bez-lan-edge-native-"));
  const file = join(temp, "fixture.json");
  try {
    const original = JSON.stringify(input);
    writeFileSync(file, original);
    const result = spawnSync(process.execPath, ["--import", "tsx", "src/cli/render-lan-smart-edge.ts"], {
      encoding: "utf8", env: { ...process.env, LAN_SMART_EDGE_SOURCE_CONFIG: file,
        LAN_SMART_EDGE_LISTEN_IP: address, VPN_PANEL_INFRA_CONFIG: resolve("config/infrastructure.example.json"), LAN_SMART_EDGE_INCLUDE_FI: "0", LAN_SMART_EDGE_TPROXY: "0",
        VPN_PANEL_LAN_EDGE_LISTENER_PLANNER: planner },
    });
    assert.equal(readFileSync(file, "utf8"), original);
    return result;
  } finally { rmSync(temp, { recursive: true, force: true }); }
}

test("actual Xray config renderer returns no candidate for a missing selected Rust planner", () => {
  const result = run(resolve("missing-lan-edge-planner"));
  assert.equal(result.status, 1, result.stderr);
  assert.equal(result.stdout, "");
  assert.match(result.stderr, /selected Rust LAN listener planner/);
});

const binary = process.env.BEZ_LAN_EDGE_PLANNER_TEST_BIN;
test("real CLI emits byte-identical Xray candidate with the same stable listener order", { skip: !binary }, () => {
  const legacy = run("");
  const native = run(binary!);
  assert.equal(legacy.status, 0, legacy.stderr);
  assert.equal(native.status, 0, native.stderr);
  assert.equal(native.stdout, legacy.stdout);
  assert.deepEqual(JSON.parse(native.stdout).inbounds.map(({ tag, listen }: {tag:string, listen:string}) => [tag, listen]),
    [["in-lan-smart-tls", "192.0.2.1"], ["in-lan-smart-http", "192.0.2.1"]]);
});

test("incomplete listener source and non-IPv4 bind never emit a candidate", { skip: !binary }, () => {
  for (const planner of ["", binary!]) {
    const incomplete = run(planner, { ...fixture, inbounds: fixture.inbounds.slice(0, 3) });
    const invalidAddress = run(planner, fixture, "::1");
    assert.notEqual(incomplete.status, 0);
    assert.notEqual(invalidAddress.status, 0);
    assert.equal(incomplete.stdout + invalidAddress.stdout, "");
  }
});

test("TPROXY candidate assembly consumes the same native LAN listeners without changing its own route", { skip: !binary }, async () => {
  const { renderLanSmartEdgeWithTelegramTproxy } = await import("../src/lan-smart-edge.js");
  const { loadTelegramTransparentLaneConfig } = await import("../src/telegram-transparent-lane.js");
  const base = { ...fixture, routing: { rules: [], balancers: [{ tag: "us-auto" }] } };
  const config = await loadTelegramTransparentLaneConfig();
  const native = renderLanSmartEdgeWithTelegramTproxy(base, "192.0.2.1", config, (tags, listenAddress) => {
    const run = spawnSync(binary!, ["lan-smart-edge-listeners", "--json"], { encoding: "utf8",
      input: JSON.stringify({ tags, listenAddress }) });
    assert.equal(run.status, 0, run.stderr);
    return JSON.parse(run.stdout).indices;
  });
  assert.deepEqual(native, renderLanSmartEdgeWithTelegramTproxy(base, "192.0.2.1", config));
});
