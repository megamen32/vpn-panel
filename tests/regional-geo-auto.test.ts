import assert from "node:assert/strict";
import test from "node:test";
import type { DbPool } from "../src/db.js";
import type { SecureConfig } from "../src/secure-config.js";
import { regionalRelayServerConfig } from "../src/xray-configs.js";

type Json = Record<string, any>;
const pool = { query: async () => ({ rows: [{ id: "11111111-1111-4111-8111-111111111111", email: "qa" }] }) } as unknown as DbPool;
function fixture(options: Record<string, unknown> = {}): SecureConfig {
  return {
    defaults: { fingerprint: "chrome", flow: "xtls-rprx-vision", sni: "relay.example.test", domain_strategy: "IPIfNonMatch" },
    nodes: [],
    server_configs: { "regional-relays": {
      private_key: "qa-private-key", server_names: ["relay.example.test"], short_ids: ["abcd"],
      fi_transport: "hysteria2", fi_address: "192.0.2.10", fi_hysteria_auth: "qa-fi-auth",
      us_transport: "hysteria2", us_address: "198.51.100.10", us_hysteria_auth: "qa-us-auth",
      ...options,
    } },
    happ: { provider_code: "qa", auth_key: "", base_url: "https://example.test" },
    vps: { host: "", port: 22, username: "root", password: "", private_key: "", passphrase: "", label: "VPS" },
    vps_list: [],
  };
}

const routes: Array<[string, string, number]> = [
  ["full-de-relay", "de", 21184], ["smart-de-relay", "de", 21184],
  ["full-us-relay", "us", 21180], ["smart-us-relay", "us", 21180],
  ["fi-helsinki-relay", "fi", 21186],
];

for (const options of [
  {},
  { proxy5_us_auto_enabled: true },
  { tailscale_autoheal_enabled: true, de_tailscale_address: "100.64.77.11", us_tailscale_address: "100.64.77.12" },
  { us_tcp_socks_address: "203.0.113.50", smart_aivpn_enabled: true, smart_aivpn_us_udp: true, proxy5_us_auto_enabled: true },
]) {
  test("regional geo AUTO preserves clients and existing rules: " + JSON.stringify(options), async () => {
    const before = await regionalRelayServerConfig(pool, fixture(options)) as Json;
    const after = await regionalRelayServerConfig(pool, fixture({ ...options, geo_auto_enabled: true })) as Json;
    assert.deepEqual(after.inbounds, before.inbounds);
    assert.ok(after.inbounds.every((i: Json) => i.settings.clients.some((client: Json) => client.id === "11111111-1111-4111-8111-111111111111")));
    assert.deepEqual(after.outbounds.filter((o: Json) => !/^to-(de|us|fi)-geo-auto$/.test(o.tag)), before.outbounds);
    assert.deepEqual(after.routing.balancers, before.routing.balancers);
    assert.deepEqual(after.routing.rules[0], before.routing.rules[0]);
    assert.equal(after.routing.rules[0].outboundTag, "block");
    for (const [inbound, region, port] of routes) {
      assert.deepEqual(after.outbounds.find((o: Json) => o.tag === "to-" + region + "-geo-auto"), {
        tag: "to-" + region + "-geo-auto", protocol: "socks",
        settings: { servers: [{ address: "127.0.0.1", port }] },
      });
      const original = before.routing.rules.filter((r: Json) => r.inboundTag?.includes(inbound));
      const modified = after.routing.rules.filter((r: Json) => r.inboundTag?.includes(inbound));
      if (inbound.startsWith("smart")) {
        const beforeProbe = original.shift();
        const afterProbe = modified.shift();
        const tcp = original.find((r: Json) => r.network?.split(",").includes("tcp"));
        const vpn = tcp.outboundTag ? { outboundTag: tcp.outboundTag } : { balancerTag: tcp.balancerTag };
        assert.deepEqual(beforeProbe, {
          type: "field", inboundTag: [inbound], network: "tcp", port: "443",
          domain: ["full:speed.cloudflare.com"], ...vpn,
        });
        assert.deepEqual(afterProbe, {
          type: "field", inboundTag: [inbound], network: "tcp", port: "443",
          domain: ["full:speed.cloudflare.com"], outboundTag: "to-" + region + "-geo-auto",
        });
      }
      const tcpIndex = original.findIndex((r: Json) => r.network?.split(",").includes("tcp"));
      assert.ok(tcpIndex >= 0);
      const target = { ...original[tcpIndex], network: "tcp", outboundTag: "to-" + region + "-geo-auto" };
      delete target.balancerTag;
      assert.deepEqual(modified, [...original.slice(0, tcpIndex), target, ...original.slice(tcpIndex)]);
    }
  });
}

test("geo AUTO defaults to false and rejects non-boolean flags", async () => {
  const base = await regionalRelayServerConfig(pool, fixture());
  assert.deepEqual(await regionalRelayServerConfig(pool, fixture({ geo_auto_enabled: false })), base);
  for (const value of ["true", 0, 1, null, [], {}]) {
    await assert.rejects(() => regionalRelayServerConfig(pool, fixture({ geo_auto_enabled: value })), /geo_auto_enabled must be a boolean/);
  }
});

test("new and old DE aliases resolve to the same dial address without changing SNI", async () => {
  for (const alias of ["vd.example.com", "vpn2.example.com"]) {
    const config = await regionalRelayServerConfig(pool, fixture({ de_server_name: alias })) as Json;
    const de = config.outbounds.find((outbound: Json) => outbound.tag === "to-de-httpupgrade");
    assert.equal(de.settings.vnext[0].address, "192.0.2.15");
    assert.equal(de.streamSettings.tlsSettings.serverName, alias);
  }
});
