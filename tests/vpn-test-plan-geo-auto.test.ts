import assert from "node:assert/strict";
import test from "node:test";
import { renderVpnTestPlan } from "../src/cli/render-vpn-test-plan.js";
import type { SecureConfig } from "../src/secure-config.js";

type Json = Record<string, any>;

const fixture = (flags: Record<string, unknown> = {}): SecureConfig => ({
  defaults: { fingerprint: "chrome", flow: "xtls-rprx-vision", sni: "relay.example.test", domain_strategy: "IPIfNonMatch" },
  nodes: [
    ...["smart-de-relay", "full-de-relay", "smart-de-relay-mobile", "full-de-relay-mobile",
      "smart-us-relay", "full-us-relay", "smart-us-relay-mobile", "full-us-relay-mobile",
      "fi-helsinki-relay"].map((id) => ({ id, address: "192.0.2.30", port: 443, kind: "vless-reality", enabled: true })),
    { id: "de-reality", address: "192.0.2.31", port: 443, kind: "vless-reality", enabled: true },
    { id: "us-hysteria2", address: "192.0.2.32", port: 24443, kind: "hysteria2", enabled: true },
  ],
  server_configs: { "regional-relays": flags },
  happ: { provider_code: "qa", auth_key: "", base_url: "https://example.test" },
  vps: { host: "", port: 22, username: "root", password: "", private_key: "", passphrase: "", label: "VPS" },
  vps_list: [
    { id: "de", host: "198.51.100.20", port: 22, username: "root", password: "", private_key: "", passphrase: "", label: "Germany" },
    { id: "us", host: "198.51.100.10", port: 22, username: "root", password: "", private_key: "", passphrase: "", label: "USA" },
  ],
});

test("geo AUTO regional relay expectations use region only and retain native Smart/Full modes", async () => {
  const plan = await renderVpnTestPlan({}, fixture({ geo_auto_enabled: true })) as Json;
  const regional = [
    ["smart-de-relay", "smart", "DE"], ["full-de-relay", "full", "DE"],
    ["smart-de-relay-mobile", "smart", "DE"], ["full-de-relay-mobile", "full", "DE"],
    ["smart-us-relay", "smart", "US"], ["full-us-relay", "full", "US"],
    ["smart-us-relay-mobile", "smart", "US"], ["full-us-relay-mobile", "full", "US"],
    ["fi-helsinki-relay", "full", "FI"],
  ];
  for (const [id, mode, region] of regional) {
    assert.deepEqual(plan.endpointExpectations[id], { mode, region }, id);
  }
  assert.deepEqual(plan.endpointExpectations["de-reality"], { mode: "diagnostic", region: "DE", exitIp: "198.51.100.20" });
  assert.deepEqual(plan.endpointExpectations["us-hysteria2"], { mode: "diagnostic", region: "US", exitIp: "198.51.100.10" });
});

test("geo AUTO off preserves legacy Proxy5 US pin exception and other exact regional relay IPs", async () => {
  const plan = await renderVpnTestPlan({}, fixture({ proxy5_us_auto_enabled: true })) as Json;
  assert.deepEqual(plan.endpointExpectations["smart-us-relay"], { mode: "smart", region: "US" });
  assert.deepEqual(plan.endpointExpectations["smart-us-relay-mobile"], { mode: "smart", region: "US" });
  assert.equal(plan.endpointExpectations["full-us-relay"].exitIp, "198.51.100.10");
  assert.equal(plan.endpointExpectations["smart-de-relay"].exitIp, "198.51.100.20");
  assert.equal(plan.endpointExpectations["de-reality"].exitIp, "198.51.100.20");
  assert.equal(plan.endpointExpectations["us-hysteria2"].exitIp, "198.51.100.10");
});
