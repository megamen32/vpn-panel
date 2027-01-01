type DbPool = any;
type SecureConfig = any;
import assert from "node:assert/strict";
import test from "node:test";
import { renderVpnTestPlan } from "./fixtures/vpn-plan.js";

const pool = { query: async () => ({ rows: [{ id: "11111111-1111-4111-8111-111111111111", email: "qa" }] }) } as unknown as DbPool;
const socksAddress = "203.0.113.50";
const socksTag = "to-us-socks-via-fi";
type Json = Record<string, any>;

function fixture(overrides: Record<string, unknown> = {}): SecureConfig {
  return {
    defaults: { fingerprint: "chrome", flow: "xtls-rprx-vision", sni: "relay.example.test", domain_strategy: "IPIfNonMatch" },
    nodes: ["full-us-relay", "smart-us-relay", "full-us-relay-mobile", "smart-us-relay-mobile",
      "us-reality", "us-hysteria2", "full-us-relay-other", "full-de-relay"].map((id) => ({
      id, address: "192.0.2.20", port: 443, kind: "vless-reality", enabled: true,
    })),
    server_configs: {
      "regional-relays": {
        private_key: "qa-private-key", server_names: ["relay.example.test"], short_ids: ["abcd"],
        relay_uuid: "22222222-2222-4222-8222-222222222222",
        fi_transport: "hysteria2", fi_address: "192.0.2.10", fi_hysteria_auth: "qa-fi-auth",
        us_transport: "hysteria2", us_address: "198.51.100.10", us_hysteria_auth: "qa-us-auth",
        ...overrides,
      },
    },
    happ: { provider_code: "qa", auth_key: "", base_url: "https://example.test" },
    vps: { host: "", port: 22, username: "root", password: "", private_key: "", passphrase: "", label: "VPS" },
    vps_list: [
      { id: "us", host: "198.51.100.10", port: 22, username: "root", password: "", private_key: "", passphrase: "", label: "USA" },
      { id: "de", host: "198.51.100.20", port: 22, username: "root", password: "", private_key: "", passphrase: "", label: "Germany" },
    ],
  };
}

test("test plan pins only Full and Smart US relay TCP exits, including mobile variants", async () => {
  const baseline = await renderVpnTestPlan({ eligibility: { requireUdp: false } }, fixture()) as Json;
  const plan = await renderVpnTestPlan({ eligibility: { requireUdp: false } }, fixture({ us_tcp_socks_address: socksAddress })) as Json;
  assert.deepEqual(plan.endpointCatalog, baseline.endpointCatalog);
  assert.deepEqual(plan.eligibility, baseline.eligibility);
  for (const id of ["full-us-relay", "smart-us-relay", "full-us-relay-mobile", "smart-us-relay-mobile"]) {
    assert.deepEqual(plan.endpointExpectations[id], { ...baseline.endpointExpectations[id], exitIp: socksAddress });
  }
  for (const id of ["us-reality", "us-hysteria2", "full-us-relay-other", "full-de-relay", "fi-helsinki-relay"]) {
    assert.deepEqual(plan.endpointExpectations[id], baseline.endpointExpectations[id]);
  }
  assert.equal(plan.endpointExpectations["us-hysteria2"].exitIp, "198.51.100.10");
});

test("test plan uses the same regional override precedence as the relay generator", async () => {
  const secure = fixture({ us_tcp_socks_address: socksAddress });
  secure.server_configs.ru = { us_tcp_socks_address: "203.0.113.51" };
  const plan = await renderVpnTestPlan({}, secure) as Json;
  assert.equal(plan.endpointExpectations["full-us-relay"].exitIp, socksAddress);
});


test("Proxy5 US AUTO test plan does not falsely pin a rotating US IP", async () => {
  const secure = fixture({ us_tcp_socks_address: socksAddress, proxy5_us_auto_enabled: true });
  const plan = await renderVpnTestPlan({}, secure) as Json;
  assert.deepEqual(plan.endpointExpectations["smart-us-relay"], { mode: "smart", region: "US" });
  assert.deepEqual(plan.endpointExpectations["smart-us-relay-mobile"], { mode: "smart", region: "US" });
  assert.equal(plan.endpointExpectations["full-us-relay"].exitIp, socksAddress);
  assert.equal(plan.endpointExpectations["us-hysteria2"].exitIp, "198.51.100.10");
});
