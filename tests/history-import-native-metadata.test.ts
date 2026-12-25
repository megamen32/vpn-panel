import assert from "node:assert/strict";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { importFile } from "../src/cli/import-vpn-test-history.js";
import type { VpnTestEvent } from "../src/vpn-test-telemetry.js";

const fixture = {
  node: "mac-android88", host: "ignored", engine: "custom-smartdns-sing-box", profile: "health",
  timestamp: "2025-12-20T13:00:00Z",
  results: [{ id: "route", fail: 0, eligible: false, sites: [{ label: "service", ok: false }] }],
};

async function capture(planner: string, content: unknown = fixture, receipt: VpnTestEvent[] = []) {
  const temp = await mkdtemp(join(tmpdir(), "bez-history-metadata-"));
  const file = join(temp, "fixture.json");
  const previous = process.env.VPN_PANEL_HISTORY_PLANNER;
  try {
    process.env.VPN_PANEL_HISTORY_PLANNER = planner;
    await writeFile(file, JSON.stringify(content));
    const accepted = await importFile(file, async (event) => { receipt.push(event); });
    return { accepted, receipt };
  } finally {
    if (previous === undefined) delete process.env.VPN_PANEL_HISTORY_PLANNER;
    else process.env.VPN_PANEL_HISTORY_PLANNER = previous;
    await rm(temp, { recursive: true, force: true });
  }
}

test("actual per-file importer rejects missing selected Rust engine before recording events", async () => {
  const receipt: VpnTestEvent[] = [];
  await assert.rejects(capture(join(tmpdir(), "bez-history-nonexistent-planner"), fixture, receipt), /selected Rust history metadata/);
  assert.deepEqual(receipt, []);
});

const binary = process.env.BEZ_HISTORY_METADATA_BIN;
test("real importer emits the same plans to the fake writer for legacy edge cases", { skip: !binary }, async () => {
  function stable(receipt: VpnTestEvent[]) {
    return receipt.map(({ eventId: _, payload, ...item }) => ({
      ...item, payload: Object.fromEntries(Object.entries(payload).filter(([key]) => key !== "artifactPath")),
    }));
  }
  for (const input of [
    fixture, { ...fixture, node: "", engine: "SMARTDNS", profile: "quick" },
    { ...fixture, node: null, host: "external-44", engine: "smartdns" },
    { ...fixture, node: null, host: null, engine: null, profile: "other" },
    { ...fixture, endpoints: [] },
  ]) {
    const legacy = await capture("", input);
    const native = await capture(binary!, input);
    assert.equal(native.accepted, legacy.accepted);
    assert.deepEqual(stable(native.receipt), stable(legacy.receipt));
  }
});
