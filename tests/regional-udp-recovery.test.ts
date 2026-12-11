import assert from "node:assert/strict";
import test from "node:test";
import type { DbPool } from "../src/db.js";
import type { SecureConfig } from "../src/secure-config.js";
import { regionalRelayServerConfig } from "../src/xray-configs.js";

type Obj = Record<string, any>;
const pool = { query: async () => ({ rows: [{ id: "11111111-1111-4111-8111-111111111111", email: "qa" }] }) } as unknown as DbPool;

function secure(overrides: Record<string, unknown> = {}): SecureConfig {
  return {
    defaults: { fingerprint: "chrome", flow: "xtls-rprx-vision", sni: "www.google.com", domain_strategy: "IPIfNonMatch" },
    nodes: [{
      id: "fi-helsinki-relay", label: "FI relay", enabled: true, kind: "vless",
      address: "192.0.2.17", port: 443, sni: "fi.runet.example.com",
    } as SecureConfig["nodes"][number]],
    server_configs: { "regional-relays": {
      private_key: "fixture-only", server_names: ["www.google.com"], short_ids: ["abcd"],
      relay_uuid: "22222222-2222-4222-8222-222222222222",
      de_address: "vd.example.com", de_transport: "httpupgrade",
      fi_address: "192.0.2.16", fi_transport: "vless",
      fi_relay_uuid: "33333333-3333-4333-8333-333333333333",
      fi_public_key: "fixture-only-fi-key", fi_short_id: "abcd", fi_sni: "www.google.com",
      us_address: "192.0.2.10", us_transport: "xhttp",
      us_cdn2_address: "us-cdn2.example.net", ...overrides,
    } },
    happ: { provider_code: "qa", auth_key: "", base_url: "https://example.test" },
    vps: { host: "", port: 22, username: "root", password: "", private_key: "", passphrase: "", label: "VPS" },
    vps_list: [],
  };
}
function outbound(config: Obj, tag: string): Obj {
  const found = config.outbounds.find((out: Obj) => out.tag === tag);
  assert.ok(found, "missing " + tag);
  return found;
}

// Fast unit regression cases; no network, expected below one second.
test("DE HTTPUpgrade keeps the authenticated backend Host independent of TLS SNI", async () => {
  const config = await regionalRelayServerConfig(pool, secure({
    de_hup_host: "vpn2.example.com", tailscale_autoheal_enabled: true,
    de_tailscale_address: "100.64.77.11",
  })) as Obj;
  for (const tag of ["to-de-httpupgrade", "to-de-httpupgrade-tailnet"]) {
    const stream = outbound(config, tag).streamSettings;
    assert.equal(stream.tlsSettings.serverName, "vd.example.com");
    assert.equal(stream.httpupgradeSettings.host, "vpn2.example.com");
    assert.equal(stream.httpupgradeSettings.path, "/hup");
  }
});

test("FI rejects its own public ingress even with a TCP dialer configured", async () => {
  await assert.rejects(() => regionalRelayServerConfig(pool, secure({
    fi_address: "192.0.2.17", fi_sni: "fi.runet.example.com",
    fi_tcp_dialer_socks_port: 14220,
  })), /FI exit points to its own public relay ingress/);
});

test("FI TCP dialer carries the authenticated VLESS transport while UDP stays country pinned", async () => {
  const config = await regionalRelayServerConfig(pool, secure({ fi_tcp_dialer_socks_port: 14220 })) as Obj;
  const fi = outbound(config, "to-fi-reality");
  assert.equal(fi.settings.vnext[0].address, "192.0.2.16");
  assert.equal(fi.streamSettings.realitySettings.serverName, "www.google.com");
  assert.equal(fi.streamSettings.sockopt.dialerProxy, "to-fi-ssh-dialer");
  assert.deepEqual(outbound(config, "to-fi-ssh-dialer").settings.servers, [{ address: "127.0.0.1", port: 14220 }]);
  const route = config.routing.rules.find((rule: Obj) => rule.inboundTag?.includes("fi-helsinki-relay"));
  assert.equal(route.network, "tcp,udp");
  assert.equal(route.outboundTag, "to-fi-reality");
});

test("FI does not send Hysteria UDP into a TCP-only dialer and rejects invalid ports", async () => {
  await assert.rejects(() => regionalRelayServerConfig(pool, secure({
    fi_transport: "hysteria2", fi_hysteria_auth: "fixture-only",
    fi_tcp_dialer_socks_port: 14220,
  })), /FI TCP dialer requires a VLESS Reality outbound/);
  for (const value of [0, -1, 65536, 1.5, true, null, "14220x"]) {
    await assert.rejects(() => regionalRelayServerConfig(pool, secure({
      fi_tcp_dialer_socks_port: value,
    })), /FI TCP dialer SOCKS port must be an integer/);
  }
});
