import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { spawnSync } from "node:child_process";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import {
  HAOS_REGIONAL_AUTO, regionalAutoLeavesFromNative, withRegionalAutoLeaves, type JsonObject,
} from "../src/haos-regional-autoheal.js";

const uuid = "725f1bd0-f105-4a49-84de-c0d189af9149";
const names = { de: "full-de.example.test", us: "full-us.example.test", fi: "fi.example.test" };

function nativeFixture(): JsonObject {
  const privateKey = randomBytes(32).toString("base64url");
  return {
    inbounds: HAOS_REGIONAL_AUTO.map((spec) => ({
      tag: spec.endpoint, port: spec.port, protocol: "vless",
      settings: { clients: [{ id: uuid, email: "haos-smart-edge-router", flow: "xtls-rprx-vision" }] },
      streamSettings: { security: "reality", realitySettings: {
        privateKey, serverNames: Object.values(names), shortIds: ["aabbccdd"],
      } },
    })),
    outbounds: HAOS_REGIONAL_AUTO.map((spec) => ({
      tag: "to-" + spec.region + "-geo-auto", protocol: "socks",
      settings: { servers: [{ address: "127.0.0.1", port: spec.socksPort }] },
    })),
    routing: { rules: HAOS_REGIONAL_AUTO.map((spec) => ({
      inboundTag: [spec.endpoint], network: "tcp", outboundTag: "to-" + spec.region + "-geo-auto",
    })) },
  };
}

function sourceFixture(): JsonObject {
  return {
    log: { level: "warn" },
    inbounds: [{ type: "http", tag: "lan-ru-http", listen_port: 3130 }],
    route: { rules: [
      { inbound: ["lan-ru-http"], domain_suffix: ["openai.com"], outbound: "openai-us-route" },
      { inbound: ["lan-ru-http"], outbound: "direct" },
      { inbound: ["lan-de-http"], outbound: "de-regional" },
    ], final: "world-auto" },
    outbounds: [
      { type: "vless", tag: "de-cdn", uuid: "original-de", custom: { keep: true } },
      { type: "vless", tag: "us-cdn", uuid: "original-us" },
      { type: "hysteria2", tag: "us-hysteria2", password: "DEMO-abcdefgh" },
      { type: "vless", tag: "fi-helsinki", uuid: "original-fi" },
      { type: "urltest", tag: "de-regional", outbounds: ["de-cdn"], interval: "10s" },
      { type: "urltest", tag: "us-regional", outbounds: ["us-cdn", "us-hysteria2"], interval: "10s" },
      { type: "urltest", tag: "fi-regional", outbounds: ["fi-helsinki"], interval: "10s" },
      { type: "urltest", tag: "world-auto", outbounds: ["de-cdn", "fi-helsinki", "us-cdn", "us-hysteria2"], interval: "30s" },
      { type: "urltest", tag: "telegram-auto", outbounds: ["de-cdn", "fi-helsinki"] },
      { type: "selector", tag: "openai-us-route", outbounds: ["us-hysteria2", "de-cdn"] },
      { type: "direct", tag: "direct" },
    ],
    experimental: { clash_api: { external_controller: "127.0.0.1:19095" } },
  };
}

test("regional AUTO tuple is derived from native authorization and Reality material", () => {
  const native = nativeFixture();
  const leaves = regionalAutoLeavesFromNative(native, uuid, names);
  assert.deepEqual(leaves.map((leaf) => [leaf.tag, leaf.type, leaf.server, leaf.server_port]), [
    ["de-panel-auto", "vless", "10.77.0.11", 23444],
    ["us-panel-auto", "vless", "10.77.0.11", 23446],
    ["fi-panel-auto", "vless", "10.77.0.11", 23448],
  ]);
  assert.equal(new Set(leaves.map((leaf) => leaf.uuid)).size, 1);
  const secret = ((native.inbounds as any[])[0].streamSettings.realitySettings.privateKey);
  assert.equal(JSON.stringify(leaves).includes(secret), false);
  for (const leaf of leaves) {
    assert.equal((leaf.tls as any).enabled, true);
    assert.equal((leaf.tls as any).reality.enabled, true);
    assert.equal((leaf.tls as any).reality.public_key.length, 43);
  }
});

test("regional AUTO rejects mismatched native auth, country port, SNI and TCP route", () => {
  for (const alter of [
    (native: any) => { native.inbounds[0].settings.clients = []; },
    (native: any) => { native.inbounds[0].port = 23445; },
    (native: any) => { native.inbounds[0].streamSettings.realitySettings.serverNames = ["other.example.test"]; },
    (native: any) => { native.outbounds[0].settings.servers[0].port = 21180; },
    (native: any) => { native.routing.rules[0].outboundTag = "direct-ru"; },
  ]) {
    const native = nativeFixture();
    alter(native);
    assert.throws(() => regionalAutoLeavesFromNative(native, uuid, names), /HAOS regional AUTO:/);
  }
});

test("adding AUTO keeps every original reserve, route, listener and other selector", () => {
  const input = sourceFixture();
  const original = structuredClone(input);
  const leaves = regionalAutoLeavesFromNative(nativeFixture(), uuid, names);
  const output = withRegionalAutoLeaves(input, leaves);
  assert.deepEqual(input, original);
  const { outbounds: oldOutbounds, ...oldOther } = original;
  const { outbounds: newOutbounds, ...newOther } = output;
  assert.deepEqual(newOther, oldOther);
  const groups = new Set(["de-regional", "us-regional", "fi-regional", "world-auto"]);
  const byTag = new Map((newOutbounds as any[]).map((item) => [item.tag, item]));
  for (const old of oldOutbounds as any[]) {
    const updated = byTag.get(old.tag);
    if (!groups.has(old.tag)) assert.deepEqual(updated, old);
    else {
      const { outbounds: members, ...fields } = updated;
      const { outbounds: previous, ...previousFields } = old;
      assert.deepEqual(fields, previousFields);
      assert.deepEqual(members.slice(0, previous.length), previous);
    }
  }
  assert.deepEqual(byTag.get("world-auto").outbounds.slice(-3), ["de-panel-auto", "us-panel-auto", "fi-panel-auto"]);
  assert.deepEqual(byTag.get("de-regional").outbounds, ["de-cdn", "de-panel-auto"]);
  assert.deepEqual(byTag.get("us-regional").outbounds, ["us-cdn", "us-hysteria2", "us-panel-auto"]);
  assert.deepEqual(byTag.get("fi-regional").outbounds, ["fi-helsinki", "fi-panel-auto"]);
  assert.deepEqual(withRegionalAutoLeaves(output, leaves), output);
});

test("AUTO candidates cannot inject a bypass or a wrong-country leaf", () => {
  const leaves = regionalAutoLeavesFromNative(nativeFixture(), uuid, names);
  assert.throws(() => withRegionalAutoLeaves(sourceFixture(), leaves.slice(0, 2)), /exactly three/);
  const detoured = structuredClone(leaves);
  detoured[0].detour = "direct";
  assert.throws(() => withRegionalAutoLeaves(sourceFixture(), detoured), /invalid protected tuple/);
  const input = sourceFixture();
  (input.outbounds as any[]).find((item) => item.tag === "de-regional").outbounds.push("us-panel-auto");
  assert.throws(() => withRegionalAutoLeaves(input, leaves), /wrong-country relay/);
});

test("the explicit renderer reports parse failures without echoing protected input", async () => {
  const dir = await mkdtemp(path.join(os.tmpdir(), "haos-auto-cli-"));
  try {
    const source = path.join(dir, "private.json");
    await writeFile(source, "{private-secret-marker", { mode: 0o600 });
    const result = spawnSync(process.execPath, [
      "--import", "tsx", "src/cli/render-haos-regional-autoheal.ts",
      "--input", source, "--output", path.join(dir, "candidate.json"),
    ], { encoding: "utf8", env: { ...process.env, DATABASE_URL: "" } });
    assert.notEqual(result.status, 0);
    assert.equal(result.stdout, "");
    assert.match(result.stderr, /operation failed/);
    assert.equal(result.stderr.includes("private-secret-marker"), false);
  } finally { await rm(dir, { recursive: true, force: true }); }
});
