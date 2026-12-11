import assert from "node:assert/strict";
import test from "node:test";
import { renderVpnTestPlan } from "../src/cli/render-vpn-test-plan.js";
import type { SecureConfig } from "../src/secure-config.js";

const secure: SecureConfig = {
  defaults: { fingerprint: "chrome", flow: "xtls-rprx-vision", sni: "ya.ru", domain_strategy: "IPIfNonMatch" },
  nodes: [
    { id: "de-direct", label: "DE", address: "de.example.test", port: 443, kind: "vless-reality", enabled: true },
    { id: "us-reality", label: "US", address: "us.example.test", port: 443, kind: "vless-reality", enabled: false },
  ],
  server_configs: {},
  happ: { provider_code: "", auth_key: "", base_url: "https://happ-proxy.com" },
  vps: { host: "", port: 22, username: "root", password: "", private_key: "", passphrase: "", label: "VPS" },
  vps_list: [],
};

test("VPN test plan renderer includes enabled nodes and the owner-managed Helsinki relay", async () => {
  const plan = await renderVpnTestPlan({ schemaVersion: 1, targets: {}, endpointExpectations: { stale: {} } }, secure);
  assert.equal(plan.generatedFrom, "secure.json:nodes");
  assert.deepEqual((plan.endpointCatalog as Array<Record<string, unknown>>).map((item) => item.id), ["de-direct", "fi-helsinki-relay"]);
  assert.deepEqual(plan.endpointExpectations, {
    "de-direct": { mode: "diagnostic", region: "DE" },
    "fi-helsinki-relay": { mode: "full", region: "FI" },
  });
});

test("VPN test plan keeps an enabled Helsinki node once and identifies FI diagnostic transports", async () => {
  const plan = await renderVpnTestPlan({}, {
    ...secure,
    nodes: [
      { id: "fi-helsinki-relay", label: "Finland", address: "relay.example.test", port: 443, kind: "vless-reality", enabled: true },
      { id: "fi-hysteria2", address: "fi.example.test", port: 24443, kind: "hysteria2", enabled: true },
    ],
  });
  const catalog = plan.endpointCatalog as Array<Record<string, unknown>>;
  assert.deepEqual(catalog.map((item) => item.id), ["fi-helsinki-relay", "fi-hysteria2"]);
  assert.equal(catalog[0].address, "relay.example.test");
  assert.equal(catalog[1].region, "FI");
  assert.deepEqual(plan.endpointExpectations, {
    "fi-helsinki-relay": { mode: "full", region: "FI" },
    "fi-hysteria2": { mode: "diagnostic", region: "FI" },
  });
});
