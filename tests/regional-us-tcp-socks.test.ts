import assert from "node:assert/strict";
import test from "node:test";
import type { DbPool } from "../src/db.js";
import type { SecureConfig } from "../src/secure-config.js";
import { regionalRelayServerConfig } from "../src/xray-configs.js";
import { renderVpnTestPlan } from "../src/cli/render-vpn-test-plan.js";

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

test("US TCP SOCKS stays dormant without an address and preserves legacy regional routing", async () => {
  const baseline = await regionalRelayServerConfig(pool, fixture()) as Json;
  assert.deepEqual(await regionalRelayServerConfig(pool, fixture({ us_tcp_socks_port: 1086 })), baseline);
  assert.ok(!baseline.outbounds.some((outbound: Json) => outbound.protocol === "socks"));
  for (const tag of ["full-us-relay", "smart-us-relay"]) {
    assert.deepEqual(baseline.routing.rules.filter((rule: Json) => rule.inboundTag.includes(tag) && rule.network && !rule.domain), [
      { type: "field", inboundTag: [tag], network: "tcp,udp", outboundTag: "to-us-hysteria2" },
    ]);
  }

  const legacy = await regionalRelayServerConfig(pool, fixture({ fi_transport: "reality", us_transport: "reality" })) as Json;
  assert.ok(legacy.routing.balancers.some((balancer: Json) => balancer.tag === "us-auto"));
  assert.ok(!legacy.outbounds.some((outbound: Json) => outbound.protocol === "socks"));
  assert.equal(legacy.routing.rules.find((rule: Json) => rule.inboundTag.includes("full-us-relay"))?.balancerTag, "us-auto");
});

test("US TCP SOCKS chains through FIN and leaves US UDP, Smart direct rules and other regions unchanged", async () => {
  const baseline = await regionalRelayServerConfig(pool, fixture()) as Json;
  const config = await regionalRelayServerConfig(pool, fixture({ us_tcp_socks_address: socksAddress })) as Json;
  const outbound = config.outbounds.find((item: Json) => item.tag === socksTag);
  assert.deepEqual(outbound, {
    tag: socksTag,
    protocol: "socks",
    settings: { servers: [{ address: socksAddress, port: 1085 }] },
    streamSettings: { network: "tcp", security: "none", sockopt: { dialerProxy: "to-fi-hysteria2" } },
  });
  assert.deepEqual(config.outbounds.filter((item: Json) => item.tag !== socksTag), baseline.outbounds);
  assert.deepEqual(config.inbounds, baseline.inbounds);
  assert.deepEqual(config.observatory, baseline.observatory);
  assert.deepEqual(config.routing.balancers, baseline.routing.balancers);
  assert.equal(config.routing.domainStrategy, baseline.routing.domainStrategy);
  assert.deepEqual(config.routing.rules.filter((rule: Json) => !rule.inboundTag.some((tag: string) => tag.endsWith("-us-relay"))),
    baseline.routing.rules.filter((rule: Json) => !rule.inboundTag.some((tag: string) => tag.endsWith("-us-relay"))));

  for (const tag of ["full-us-relay", "smart-us-relay"]) {
    const rules = config.routing.rules.filter((rule: Json) => rule.inboundTag.includes(tag));
    assert.deepEqual(rules.filter((rule: Json) => !rule.network),
      baseline.routing.rules.filter((rule: Json) => rule.inboundTag.includes(tag) && !rule.network));
    assert.deepEqual(rules.slice(-2), [
      { type: "field", inboundTag: [tag], network: "tcp", outboundTag: socksTag },
      { type: "field", inboundTag: [tag], network: "udp", outboundTag: "to-us-hysteria2" },
    ]);
    assert.ok(!rules.some((rule: Json) => rule.network === "udp" && rule.outboundTag !== "to-us-hysteria2"));
  }
});

test("US TCP SOCKS accepts a configured port", async () => {
  const config = await regionalRelayServerConfig(pool, fixture({ us_tcp_socks_address: socksAddress, us_tcp_socks_port: 1086 })) as Json;
  assert.equal(config.outbounds.find((outbound: Json) => outbound.tag === socksTag).settings.servers[0].port, 1086);
});

test("US TCP SOCKS refuses a missing FIN hop or missing US HY2 instead of using another country", async () => {
  await assert.rejects(() => regionalRelayServerConfig(pool, fixture({
    us_tcp_socks_address: socksAddress, fi_transport: "reality",
  })), /FIN|FI/i);
  await assert.rejects(() => regionalRelayServerConfig(pool, fixture({
    us_tcp_socks_address: socksAddress, us_transport: "reality",
  })), /US HY2/i);
});

test("US TCP SOCKS refuses invalid configured ports", async () => {
  for (const port of [0, -1, 65536, 1085.5, "", null, "bad", true, {}]) {
    await assert.rejects(() => regionalRelayServerConfig(pool, fixture({
      us_tcp_socks_address: socksAddress, us_tcp_socks_port: port,
    })), /SOCKS port/i, String(port));
  }
});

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

test("Proxy5 US AUTO is opt-in, never uses RU or changes other regions", async () => {
  const baseline = await regionalRelayServerConfig(pool, fixture({ us_tcp_socks_address: socksAddress })) as Json;
  assert.deepEqual(await regionalRelayServerConfig(pool, fixture({ us_tcp_socks_address: socksAddress, proxy5_us_auto_enabled: false })), baseline);
  const config = await regionalRelayServerConfig(pool, fixture({ us_tcp_socks_address: socksAddress, proxy5_us_auto_enabled: true })) as Json;
  const outbound = config.outbounds.find((item: Json) => item.tag === "to-us-proxy5-auto");
  assert.deepEqual(outbound, {
    tag: "to-us-proxy5-auto", protocol: "socks",
    settings: { servers: [{ address: "127.0.0.1", port: 21180 }] },
  });
  for (const tag of ["full-de-relay", "smart-de-relay", "full-us-relay", "fi-helsinki-relay"]) {
    assert.deepEqual(config.routing.rules.filter((r: Json) => r.inboundTag.includes(tag)),
      baseline.routing.rules.filter((r: Json) => r.inboundTag.includes(tag)));
  }
  const smart = config.routing.rules.filter((r: Json) => r.inboundTag.includes("smart-us-relay"));
  const previous = baseline.routing.rules.filter((r: Json) => r.inboundTag.includes("smart-us-relay"));
  assert.deepEqual(smart[0], {
    type: "field", inboundTag: ["smart-us-relay"], network: "tcp", port: "443",
    domain: ["full:speed.cloudflare.com"], outboundTag: "to-us-proxy5-auto",
  });
  assert.deepEqual(smart.slice(1, 4), previous.slice(1, 4), "RU/private must stay direct");
  assert.deepEqual(smart.slice(-2), [
    { type: "field", inboundTag: ["smart-us-relay"], network: "tcp", outboundTag: "to-us-proxy5-auto" },
    { type: "field", inboundTag: ["smart-us-relay"], network: "udp", outboundTag: "to-us-hysteria2" },
  ]);
});

test("Proxy5 AUTO takes precedence over broken AIVPN only for Smart US TCP", async () => {
  const cfg = await regionalRelayServerConfig(pool, fixture({
    us_tcp_socks_address: socksAddress, smart_aivpn_enabled: true,
    proxy5_us_auto_enabled: true, smart_aivpn_us_udp: true,
  })) as Json;
  const smart = cfg.routing.rules.filter((r: Json) => r.inboundTag.includes("smart-us-relay"));
  assert.equal(smart.find((r: Json) => r.network === "tcp").outboundTag, "to-us-proxy5-auto");
  assert.equal(smart.find((r: Json) => r.network === "udp").outboundTag, "smart-us-cdn2-via-aivpn");
  const de = cfg.routing.rules.filter((r: Json) => r.inboundTag.includes("smart-de-relay"));
  assert.equal(de.find((r: Json) => r.network === "tcp,udp").outboundTag,
    "smart-de-httpupgrade-via-aivpn");
});

test("Proxy5 AUTO works with no legacy FI SOCKS and rejects malformed flags", async () => {
  const cfg = await regionalRelayServerConfig(pool, fixture({
    proxy5_us_auto_enabled: true, fi_transport: "reality", us_transport: "reality",
  })) as Json;
  const tcp = cfg.routing.rules.find((r: Json) =>
    r.inboundTag.includes("smart-us-relay") && r.network === "tcp");
  assert.equal(tcp.outboundTag, "to-us-proxy5-auto");
  assert.equal("balancerTag" in tcp, false);
  for (const value of ["true", 0, 1, null, [], {}]) {
    await assert.rejects(() => regionalRelayServerConfig(pool, fixture({ proxy5_us_auto_enabled: value })),
      /proxy5_us_auto_enabled must be a boolean/);
  }
});


test("Proxy5 US AUTO test plan does not falsely pin a rotating US IP", async () => {
  const secure = fixture({ us_tcp_socks_address: socksAddress, proxy5_us_auto_enabled: true });
  const plan = await renderVpnTestPlan({}, secure) as Json;
  assert.deepEqual(plan.endpointExpectations["smart-us-relay"], { mode: "smart", region: "US" });
  assert.deepEqual(plan.endpointExpectations["smart-us-relay-mobile"], { mode: "smart", region: "US" });
  assert.equal(plan.endpointExpectations["full-us-relay"].exitIp, socksAddress);
  assert.equal(plan.endpointExpectations["us-hysteria2"].exitIp, "198.51.100.10");
});
