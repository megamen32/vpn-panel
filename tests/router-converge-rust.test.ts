import assert from "node:assert/strict";
import test from "node:test";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";

import { inspectRouterLanDump, inspectRouterLanSnapshot } from "../src/router-converge.js";
import { plannerBinary } from "./helpers/bez-plan.js";

const domains = ["example.test"];
const snapshot = [
  "---FAILOVER---", "enabled=1", "---FIREWALL---",
  "firewall.vpn_panel_public_smart_edge_https.target='old'",
  "firewall.vpn_panel_public_smart_edge_https.target='DNAT'",
  "firewall.vpn_panel_public_smart_edge_https.dest_ip='192.0.2.90'",
  "firewall.vpn_panel_public_smart_edge_https.dest_port='443'",
  "firewall.vpn_panel_public_smart_edge_https.name='Old = policy'",
  "firewall.invalid-section.name='ignored'",
  "---SETTINGS---", "server=192.0.2.80", "---POLICY---", "---RULES---",
].join("\n");

test("an explicitly selected firewall planner must not fall back", async () => {
  await assert.rejects(inspectRouterLanSnapshot(domains, snapshot, "/dev/null/bez-plan"), /router firewall planner/);
});

test("native planner preserves the old router snapshot contract without appliance I/O", async () => {
  const actual = await inspectRouterLanSnapshot(domains, snapshot, plannerBinary());
  assert.deepEqual(actual, inspectRouterLanDump(domains, snapshot));
  assert.equal(actual.requiredSettings.server, "192.0.2.80");
  assert.ok(actual.firewallDiff.changed.some(x => x.field === "name" && x.from === "Old = policy"));
  assert.ok(!actual.firewallDiff.changed.some(x => ["dest_ip", "dest_port", "target"].includes(x.field)));
  assert.ok(actual.firewallDiff.missing.includes("vpn_panel_transparent_https"));
});

test("native output cannot expand router field ownership", async (t) => {
  const temp = await mkdtemp(path.join(tmpdir(), "bez-router-contract-"));
  t.after(() => rm(temp, { recursive: true, force: true }));
  const bin = path.join(temp, "fixture");
  await writeFile(bin,
    `#!/bin/sh\ncat >/dev/null\nprintf "%s\\n" '{"policyChanged":false,"settingsChanged":[],"missing":[],"changed":[{"section":"vpn_panel_public_smart_edge_https","field":"dest_ip","from":null,"to":"192.0.2.90"}]}'\n`,
    { mode: 0o700 });
  await assert.rejects(inspectRouterLanSnapshot(domains, snapshot, bin), /router firewall planner/);
});

test("the native firewall planner does not inherit panel environment", async (t) => {
  const temp = await mkdtemp(path.join(tmpdir(), "bez-router-env-"));
  const variable = "VPN_PANEL_ROUTER_FIXTURE_SENTINEL";
  const previous = process.env[variable];
  t.after(() => {
    if (previous === undefined) delete process.env[variable];
    else process.env[variable] = previous;
    return rm(temp, { recursive: true, force: true });
  });
  const bin = path.join(temp, "fixture");
  await writeFile(bin,
    '#!/bin/sh\ncat >/dev/null\n[ -z "$VPN_PANEL_ROUTER_FIXTURE_SENTINEL" ] || exit 63\nprintf "%s\\n" "{\\"policyChanged\\":false,\\"settingsChanged\\":[],\\"missing\\":[],\\"changed\\":[]}"\n',
    { mode: 0o700 });
  process.env[variable] = "fixture-only";
  assert.deepEqual((await inspectRouterLanSnapshot(domains, snapshot, bin)).firewallDiff, { missing: [], changed: [] });
});

test("the selected native planner must return DNS drift, not a partial firewall-only plan", async (t) => {
  const temp = await mkdtemp(path.join(tmpdir(), "bez-router-dns-missing-"));
  t.after(() => rm(temp, { recursive: true, force: true }));
  const bin = path.join(temp, "fixture");
  await writeFile(bin,
    '#!/bin/sh\ncat >/dev/null\nprintf "%s\\n" "{\\"policyChanged\\":false,\\"missing\\":[],\\"changed\\":[]}"\n',
    { mode: 0o700 });
  await assert.rejects(inspectRouterLanSnapshot(domains, snapshot, bin), /router firewall planner/);
});

test("the real native planner reports the same DNS drift while leaving the failover upstream alone", async () => {
  const actual = await inspectRouterLanSnapshot(domains, snapshot, plannerBinary());
  assert.deepEqual(actual.settingsChanged, inspectRouterLanDump(domains, snapshot).settingsChanged);
  assert.deepEqual(actual.settingsChanged, ["noresolv", "confdir", "dhcp_option"]);
});

test("the selected native planner must report policy drift instead of silently using the old calculation", async (t) => {
  const temp = await mkdtemp(path.join(tmpdir(), "bez-router-policy-missing-"));
  t.after(() => rm(temp, { recursive: true, force: true }));
  const bin = path.join(temp, "fixture");
  await writeFile(bin,
    '#!/bin/sh\ncat >/dev/null\nprintf "%s\\n" "{\\"settingsChanged\\":[],\\"missing\\":[],\\"changed\\":[]}"\n',
    { mode: 0o700 });
  await assert.rejects(inspectRouterLanSnapshot(domains, snapshot, bin), /router firewall planner/);
});

test("native policy drift ignores trailing whitespace but detects missing manual-repair rules", async () => {
  const saved = "---POLICY---\nrebind-domain-ok=/example.test/\n  \n---RULES---\nexample.test\n";
  const unmatched = "---POLICY---\nrebind-domain-ok=/example.test/\n---RULES---\n";
  const planner = plannerBinary();
  assert.equal((await inspectRouterLanSnapshot(domains, saved, planner)).policyChanged, false);
  assert.equal((await inspectRouterLanSnapshot(domains, unmatched, planner)).policyChanged, true);
});
