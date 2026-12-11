import test from "node:test";
import assert from "node:assert/strict";
import { VPS_REGISTRY, canonicalVpsId, getVpsRegistryEntry, publicSniEdges } from "../src/vps-registry.js";

test("VPS registry has one identity and transport contract per public edge", () => {
  assert.deepEqual(VPS_REGISTRY.map((entry) => entry.id), ["vpn2", "vusa", "finland"]);
  assert.deepEqual(VPS_REGISTRY.map((entry) => entry.publicIp), ["192.0.2.15", "192.0.2.10", "192.0.2.16"]);
  for (const entry of VPS_REGISTRY) {
    assert.equal(entry.transportPort, 24443);
    assert.equal(entry.realityPort, 23443);
    assert.equal(entry.realityBind, "127.0.0.1");
    assert.equal(entry.nginxStream, true);
    assert.equal(entry.healthUrl, "https://chatgpt.com/");
    assert.ok(entry.sni);
    assert.ok(entry.endpoint);
  }
});

test("registry keeps vpn2 origin separate from its Finland client relay", () => {
  const vpn2 = getVpsRegistryEntry("de-hysteria2");
  assert.ok(vpn2);
  assert.equal(vpn2.publicIp, "192.0.2.15");
  assert.equal(vpn2.clientAddress, "192.0.2.16");
  assert.equal(vpn2.clientPort, 24444);
  assert.equal(vpn2.clientVia, "finland");
  assert.equal(vpn2.clientSni, "vpn2.example.com");
  assert.equal(canonicalVpsId("finland-helsinki"), "finland");
});

test("all registered SNI edges are exposed to client health checks", () => {
  assert.deepEqual(publicSniEdges().map((edge) => edge.id), ["vpn2_sni", "vusa_sni", "finland_sni"]);
});
