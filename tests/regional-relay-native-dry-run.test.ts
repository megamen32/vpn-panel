import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { test } from "node:test";

const raw = {
  nodes: ["us-reality", "de-cdn-xhttp", "keep-a", "ru-smart-relay", "de-xhttp", "de-httpupgrade",
    "de-direct-ws", "de-grpc", "de-cdn", "de-cdn2", "fi-helsinki-relay", "keep-b"].map((id) =>
    ({ id, address: "example.invalid", port: 443, public_key: "fixture", short_id: "fixture" })),
  server_configs: { ru: { server_names: [] } },
};
function run(planner: string) {
  const temp = mkdtempSync(join(tmpdir(), "bez-regional-order-"));
  const file = join(temp, "fixture.json");
  try {
    const original = JSON.stringify(raw);
    writeFileSync(file, original, { mode: 0o600 });
    const result = spawnSync(process.execPath, ["--import", "tsx", "src/cli/migrate-regional-relays.ts", "--dry-run"], {
      encoding: "utf8", env: { ...process.env, VPN_PANEL_SECURE_CONFIG: file,
        VPN_PANEL_INFRA_CONFIG: resolve("config/infrastructure.example.json"), DATABASE_URL: "postgresql://unused@127.0.0.1:1/unused", VPN_PANEL_REGIONAL_ORDER_PLANNER: planner },
    });
    assert.equal(readFileSync(file, "utf8"), original);
    assert.deepEqual(readdirSync(temp), ["fixture.json"]);
    return result;
  } finally { rmSync(temp, { recursive: true, force: true }); }
}

test("actual regional-relay dry-run does not bypass an explicit missing Rust planner", () => {
  const result = run(resolve("missing-regional-relay-planner"));
  assert.equal(result.status, 1, result.stderr);
  assert.equal(result.stdout, "");
});

const binary = process.env.BEZ_REGIONAL_ORDER_TEST_BIN;
test("real dry-run summary stays unchanged and source stays read-only", { skip: !binary }, () => {
  const legacy = run("");
  const native = run(binary!);
  assert.equal(legacy.status, 0, legacy.stderr);
  assert.equal(native.status, 0, native.stderr);
  assert.deepEqual(JSON.parse(native.stdout), JSON.parse(legacy.stdout));
  assert.equal(JSON.parse(native.stdout).dryRun, true);
});

test("Rust order retains source identity and uses pre-filter anchor offset", { skip: !binary }, () => {
  const result = spawnSync(binary!, ["regional-relay-order", "--json"], { encoding: "utf8",
    input: JSON.stringify({ nodes: ["replace-other", "keep-a", "anchor", "keep-b", "anchor", "keep-c"],
      anchors: ["anchor"], remove: ["replace-other", "anchor"] }) });
  assert.equal(result.status, 0, result.stderr);
  assert.deepEqual(JSON.parse(result.stdout), { retained: [1, 3, 5], insertAt: 2 });
});

test("the complete in-memory relay candidate stays byte-identical before apply", { skip: !binary }, async () => {
  const { transformSecure } = await import("../src/cli/migrate-regional-relays.js");
  const legacy = transformSecure(raw);
  const native = transformSecure(raw, binary!);
  assert.equal(JSON.stringify(native), JSON.stringify(legacy));
  assert.deepEqual(native.nodes.slice(0, 4).map(({ id }) => id), ["keep-a", "de-xhttp", "de-httpupgrade", "smart-de-relay"]);
});

test("apply cannot bypass an explicit missing Rust planner or call apply effects", async () => {
  const { runRegionalRelayMigration } = await import("../src/cli/migrate-regional-relays.js");
  const temp = mkdtempSync(join(tmpdir(), "bez-regional-apply-failure-"));
  const file = join(temp, "fixture.json");
  const observed: string[] = [];
  try {
    const original = JSON.stringify(raw);
    writeFileSync(file, original, { mode: 0o640 });
    await assert.rejects(runRegionalRelayMigration(file, {
      dryRun: false, planner: resolve("missing-regional-relay-planner"),
      validatePending: async () => { observed.push("validate"); },
      migrate: async () => { observed.push("migrate"); },
    }), /selected Rust regional relay planner failed/);
    assert.deepEqual(observed, []);
    assert.deepEqual(readdirSync(temp), ["fixture.json"]);
    assert.equal(readFileSync(file, "utf8"), original);
  } finally { rmSync(temp, { recursive: true, force: true }); }
});

test("apply via real Rust planner preserves candidate, backup, mode and effect order", { skip: !binary }, async () => {
  const { runRegionalRelayMigration } = await import("../src/cli/migrate-regional-relays.js");
  const content = {
    ...raw,
    fixturePreserve: { value: true },
    server_configs: { ...raw.server_configs, untouched: { server_names: ["untouched.example"] },
      "regional-relays": { existing_value: "preserve" } },
  };
  const applied: string[] = [];
  for (const planner of ["", binary!]) {
    const temp = mkdtempSync(join(tmpdir(), "bez-regional-apply-parity-"));
    const file = join(temp, "fixture.json");
    const original = JSON.stringify(content);
    try {
      writeFileSync(file, original, { mode: 0o640 });
      const observed: string[] = [];
      let candidate: string | undefined;
      const result = await runRegionalRelayMigration(file, {
        dryRun: false, planner,
        validatePending: async (pending) => {
          assert.equal(pending, `${file}.pending`);
          assert.equal(readFileSync(file, "utf8"), original);
          assert.equal(statSync(pending).mode & 0o777, 0o640);
          candidate = readFileSync(pending, "utf8");
          observed.push("validate");
        },
        migrate: async () => {
          assert.notEqual(candidate, undefined);
          assert.equal(readFileSync(file, "utf8"), candidate);
          observed.push("migrate");
        },
      });
      assert.deepEqual(observed, ["validate", "migrate"]);
      assert.ok(typeof result.backupPath === "string");
      assert.equal(readFileSync(result.backupPath, "utf8"), original);
      assert.equal(statSync(result.backupPath).mode & 0o777, 0o640);
      assert.equal(statSync(file).mode & 0o777, 0o640);
      assert.deepEqual(readdirSync(temp).sort(), ["fixture.json", result.backupPath.split("/").at(-1)].sort());
      const rendered = readFileSync(file, "utf8");
      const parsed = JSON.parse(rendered);
      assert.deepEqual(parsed.fixturePreserve, content.fixturePreserve);
      assert.deepEqual(parsed.server_configs.untouched, content.server_configs.untouched);
      assert.equal(parsed.server_configs["regional-relays"].existing_value, "preserve");
      applied.push(rendered);
    } finally { rmSync(temp, { recursive: true, force: true }); }
  }
  assert.equal(applied[0], applied[1]);
});
