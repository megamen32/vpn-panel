import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { test } from "node:test";

const cli = resolve("src/cli/render-telegram-transparent-lane-candidate.ts");
const tsx = import.meta.resolve("tsx");
const fixture = readFileSync("deploy/server-88/telegram-transparent-lane.json", "utf8");
const base = {
  inbounds: [{ tag: "other", listen: "198.51.100.1" }, { tag: "in-tproxy-telegram", port: 1 }],
  outbounds: [{ tag: "direct", protocol: "freedom", fixtureUnrelated: "opaque-object-value" }],
  routing: { rules: [{ comment: "first" }, { comment: "vpn-panel:github-transparent-route" },
    { comment: "vpn-panel:telegram-transparent-lane" }, { comment: "last" }], balancers: [{ tag: "proxy" }] },
  fixturePreserved: { nested: true },
};
function run(planner: string, input: unknown = base, direct = false, lane: string | null = fixture, missingBase = false) {
  const temp = mkdtempSync(join(tmpdir(), "bez-telegram-candidate-native-"));
  const file = join(temp, "deploy/server-88/xray/config.json");
  try {
    mkdirSync(join(temp, "deploy/server-88/xray"), { recursive: true });
    const text = JSON.stringify(input);
    if (!missingBase) writeFileSync(file, text, { mode: 0o600 });
    if (lane !== null) writeFileSync(join(temp, "deploy/server-88/telegram-transparent-lane.json"), lane);
    const result = spawnSync(direct ? planner : process.execPath,
      direct ? ["telegram-lane-candidate-file"] : ["--import", tsx, cli], {
      cwd: temp, encoding: "utf8", env: { ...process.env, VPN_PANEL_TELEGRAM_CANDIDATE_PLANNER: planner },
    });
    if (!missingBase) assert.equal(readFileSync(file, "utf8"), text);
    if (lane !== null) assert.equal(readFileSync(join(temp, "deploy/server-88/telegram-transparent-lane.json"), "utf8"), lane);
    return result;
  } finally { rmSync(temp, { recursive: true, force: true }); }
}

test("actual Telegram candidate CLI refuses to emit a fallback with explicit missing Rust selection", () => {
  const result = run(cli + ".missing-executable");
  assert.notEqual(result.status, 0, result.stderr);
  assert.equal(result.stdout, "");
  assert.match(result.stderr, /selected Rust Telegram candidate planner/);
});

const binary = process.env.BEZ_TELEGRAM_CANDIDATE_TEST_BIN || process.env.BEZ_PLAN_TEST_BIN;
test("Rust candidate matches full legacy output, retains other rules and is idempotent", { skip: !binary }, () => {
  const legacy = run("");
  const first = run(binary!);
  assert.equal(legacy.status, 0, legacy.stderr);
  assert.equal(first.status, 0, first.stderr);
  const transformed = JSON.parse(first.stdout);
  assert.deepEqual(transformed, JSON.parse(legacy.stdout));
  assert.deepEqual(transformed.routing.rules.map(({ comment }: {comment:string}) => comment),
    ["vpn-panel:telegram-transparent-lane", "first", "last"]);
  assert.deepEqual(transformed.outbounds, base.outbounds);
  assert.equal(transformed.metadata.liveApply, false);
  const again = run(binary!, transformed);
  assert.equal(again.status, 0, again.stderr);
  assert.deepEqual(JSON.parse(again.stdout), transformed);
});

test("Rust candidate preserves missing balancer rejection and direct outbound compatibility", { skip: !binary }, () => {
  for (const planner of ["", binary!]) {
    const input = { ...base, routing: { ...base.routing, balancers: [] } };
    const missing = run(planner, input);
    assert.notEqual(missing.status, 0);
    assert.equal(missing.stdout, "");
    const direct = run(planner, { ...input, outbounds: [{ tag: "proxy" }] });
    assert.equal(direct.status, 0, direct.stderr);
  }
});


test("standalone native candidate uses canonical files and matches the actual legacy renderer", { skip: !binary }, () => {
  const prior = run("");
  const native = run(binary!, base, true);
  assert.equal(prior.status, 0, prior.stderr);
  assert.equal(native.status, prior.status, native.stderr);
  assert.equal(native.stderr, prior.stderr);
  const output = JSON.parse(native.stdout);
  assert.deepEqual(output, JSON.parse(prior.stdout));
  const rerun = run(binary!, output, true);
  assert.equal(rerun.status, 0, rerun.stderr);
  assert.equal(rerun.stdout, native.stdout);
});

test("standalone candidate errors are local and never emit partial configurations", { skip: !binary }, () => {
  const unsafe = JSON.parse(fixture);
  unsafe.deployment.liveApply = true;
  const noBalancer = { ...base, routing: { ...base.routing, balancers: [] } };
  for (const [result, reason] of [
    [run(binary!, base, true, null), /cannot read Telegram lane config/],
    [run(binary!, base, true, fixture, true), /cannot read Xray candidate base/],
    [run(binary!, base, true, JSON.stringify(unsafe)), /live application.*disabled/],
    [run(binary!, noBalancer, true), /requires selected outbound or balancer/],
  ] as const) {
    assert.equal(result.status, 1, result.stderr);
    assert.equal(result.stdout, "");
    assert.match(result.stderr, reason);
  }
});
