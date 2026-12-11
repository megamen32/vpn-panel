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
    nodes: [],
    server_configs: {
      "regional-relays": {
        private_key: "fixture-only", server_names: ["www.google.com"], short_ids: ["abcd"],
        relay_uuid: "22222222-2222-4222-8222-222222222222",
        de_address: "vpn2.example.com", de_transport: "xhttp",
        fi_address: "192.0.2.16", fi_transport: "hysteria2", fi_hysteria_auth: "fixture-only-fi-auth",
        fi_relay_uuid: "33333333-3333-4333-8333-333333333333", fi_public_key: "fixture-only-fi-key", fi_short_id: "abcd",
        us_address: "192.0.2.10", us_transport: "xhttp",
        us_cdn2_address: "us-cdn2.example.net",
        us_hysteria_auth: "fixture-only-us-auth", us_public_key: "fixture-only-us-key", us_short_id: "abcd",
        ...overrides,
      },
    },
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
function rules(config: Obj, tag: string): Obj[] {
  return config.routing.rules.filter((r: Obj) => r.inboundTag?.includes(tag));
}

test("tailnet autoheal opt-in is invisible to existing subscriptions and disabled config", async () => {
  const baseline = await regionalRelayServerConfig(pool, secure()) as Obj;
  const disabled = await regionalRelayServerConfig(pool, secure({
    tailscale_autoheal_enabled: false, de_tailscale_address: "100.64.77.11",
    fi_tailscale_address: "100.120.55.55", us_tailscale_address: "100.64.77.12",
  })) as Obj;
  assert.deepEqual(disabled, baseline);
  assert.ok(!baseline.outbounds.some((out: Obj) => out.tag.includes("tailnet")));
  assert.ok(!baseline.routing.balancers.some((b: Obj) => b.tag === "fi-auto"));
});

test("DE and US tailnet alternates preserve same destination and authenticated transport", async () => {
  const baseline = await regionalRelayServerConfig(pool, secure()) as Obj;
  const config = await regionalRelayServerConfig(pool, secure({
    tailscale_autoheal_enabled: true, de_tailscale_address: "100.64.77.11",
    us_tailscale_address: "100.64.77.12",
  })) as Obj;
  const de = outbound(config, "to-de-httpupgrade-tailnet");
  const us = outbound(config, "to-us-cdn2-tailnet");
  const dePublic = outbound(baseline, "to-de-httpupgrade");
  const usPublic = outbound(baseline, "to-us-cdn2");
  assert.equal(de.settings.vnext[0].address, "100.64.77.11");
  assert.equal(us.settings.vnext[0].address, "100.64.77.12");
  for (const [actual, original] of [[de, dePublic], [us, usPublic]]) {
    const sanitized = structuredClone(actual);
    sanitized.tag = original.tag;
    sanitized.settings.vnext[0].address = original.settings.vnext[0].address;
    assert.deepEqual(sanitized, original, "encryption/SNI/credentials/transport must remain unchanged");
  }
  assert.deepEqual(config.inbounds, baseline.inbounds);
  assert.deepEqual(config.routing.rules, baseline.routing.rules, "outbound routing and RU bypass stay intact");
  const deBalancer = config.routing.balancers.find((b: Obj) => b.tag === "de-auto");
  const usBalancer = config.routing.balancers.find((b: Obj) => b.tag === "us-auto");
  assert.ok(deBalancer.selector.includes("to-de-httpupgrade-tailnet"));
  assert.ok(usBalancer.selector.includes("to-us-cdn2-tailnet"));
  assert.equal(deBalancer.fallbackTag, "to-de-httpupgrade-tailnet");
  assert.equal(usBalancer.fallbackTag, "to-us-cdn2-tailnet");
  assert.ok(config.observatory.subjectSelector.includes("to-de-httpupgrade-tailnet"));
  assert.ok(config.observatory.subjectSelector.includes("to-us-cdn2-tailnet"));
});

test("FI public HY2 can fail over via same-country Reality over Tailnet", async () => {
  const config = await regionalRelayServerConfig(pool, secure({
    tailscale_autoheal_enabled: true, fi_tailscale_address: "100.101.150.120",
  })) as Obj;
  assert.equal(outbound(config, "to-fi-reality-tailnet").settings.vnext[0].address, "100.101.150.120");
  assert.equal(outbound(config, "to-fi-reality-tailnet").protocol, "vless");
  assert.equal(outbound(config, "to-fi-reality-tailnet").streamSettings.security, "reality");
  const fiBalancer = config.routing.balancers.find((b: Obj) => b.tag === "fi-auto");
  assert.deepEqual(fiBalancer.selector, ["to-fi-hysteria2", "to-fi-reality-tailnet"]);
  assert.equal(fiBalancer.fallbackTag, "to-fi-reality-tailnet");
  assert.equal(rules(config, "fi-helsinki-relay")[0].balancerTag, "fi-auto");
  assert.equal(rules(config, "fi-helsinki-relay")[0].network, "tcp,udp");
});

test("US HY2 keeps both primary+tailnet with the original authenticated UDP transport", async () => {
  const config = await regionalRelayServerConfig(pool, secure({
    tailscale_autoheal_enabled: true, us_transport: "hysteria2", us_tailscale_address: "100.64.77.12",
  })) as Obj;
  assert.equal(outbound(config, "to-us-hysteria2-tailnet").protocol, "hysteria");
  assert.equal(outbound(config, "to-us-hysteria2-tailnet").settings.address, "100.64.77.12");
  assert.equal(outbound(config, "to-us-hysteria2-tailnet").streamSettings.hysteriaSettings.auth, "fixture-only-us-auth");
  assert.deepEqual(config.routing.balancers.find((b: Obj) => b.tag === "us-auto").selector,
    ["to-us-hysteria2", "to-us-hysteria2-tailnet"]);
  assert.equal(rules(config, "full-us-relay")[0].balancerTag, "us-auto");
});


test("observatory probes every public and tailnet alternate exactly once", async () => {
  const config = await regionalRelayServerConfig(pool, secure({
    tailscale_autoheal_enabled: true,
    de_tailscale_address: "100.64.77.11",
    fi_tailscale_address: "100.120.55.55",
    us_tailscale_address: "100.64.77.12",
  })) as Obj;
  const subjects = config.observatory.subjectSelector as string[];
  assert.equal(new Set(subjects).size, subjects.length);
  for (const tag of ["to-de-httpupgrade", "to-de-httpupgrade-tailnet", "to-us-cdn2",
    "to-us-cdn2-tailnet", "to-fi-hysteria2", "to-fi-reality-tailnet"]) {
    assert.ok(subjects.includes(tag), tag);
  }
});

test("fail closed on invalid tailnet address and invalid feature flag", async () => {
  for (const bad of ["192.0.2.17", "10.77.0.40", "127.0.0.1",
    "100.63.1.1", "100.128.1.1", "100.87.300.22", "100.87.062.22", "example.com", " 100.64.77.11", 100, null]) {
    await assert.rejects(() => regionalRelayServerConfig(pool, secure({
      tailscale_autoheal_enabled: true, de_tailscale_address: bad,
    })), /Tailscale|tailnet/i, String(bad));
  }
  for (const value of ["true", 1, null, {}, []]) {
    await assert.rejects(() => regionalRelayServerConfig(pool, secure({ tailscale_autoheal_enabled: value })),
      /tailscale_autoheal_enabled must be a boolean/i);
  }
  await assert.rejects(() => regionalRelayServerConfig(pool, secure({ tailscale_autoheal_enabled: true })),
    /needs at least one configured tailnet address/i);
});
