import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import type { SecureConfig } from "../src/secure-config.js";
import { serverConfig, regionalRelayServerConfig, ruCombinedServerConfig, ruServerConfig } from "../src/xray-configs.js";
import type { DbPool } from "../src/db.js";
import { usMultiOutbounds } from "../src/xray-us-outbounds.js";

const mockPool = { query: async () => ({ rows: [] }) } as unknown as DbPool;

const secure: SecureConfig = {
  defaults: {
    fingerprint: "chrome",
    flow: "xtls-rprx-vision",
    sni: "ya.ru",
    domain_strategy: "IPIfNonMatch",
  },
  nodes: [],
  server_configs: {
    ru: {
      listen_port: 443,
      private_key: "ru-private",
      server_names: ["ya.ru"],
      short_ids: ["ru-sid"],
      de_address: "vpn2.example.com",
      de_port: 23443,
      de_public_key: "de-pbk",
      de_short_id: "de-sid",
      relay_uuid: "11111111-1111-1111-1111-111111111111",
    },
  },
};

test("smart relay uses the compact RU-only inverse-routing tags", async () => {
  const config = await regionalRelayServerConfig(mockPool, secure);
  const routing = config.routing as { rules: Array<Record<string, unknown>> };
  const rules = routing.rules.filter((rule) => (rule.inboundTag as string[]).includes("smart-de-relay"));

  assert.deepEqual(rules.map((rule) => rule.ip ?? rule.domain ?? rule.network), [
    ["full:speed.cloudflare.com"],
    ["geoip:private"],
    ["geosite:ru-inside"],
    ["geoip:ru"],
    "tcp,udp",
  ]);
  assert.equal(rules[0].balancerTag, "de-auto");
  assert.equal(rules[4].balancerTag, "de-auto");
});

test("legacy DE relay excludes the stalling XHTTP routes", async () => {
  const config = await ruServerConfig(mockPool, secure);
  const outbounds = config.outbounds as Array<{ tag: string }>;
  const balancers = config.routing as { balancers: Array<{ selector: string[] }> };
  const selector = balancers.balancers[0].selector;
  const observatory = config.observatory as { subjectSelector: string[] };

  assert.ok(outbounds.some((outbound) => outbound.tag.startsWith("to-de-reality")));
  assert.ok(selector.some((tag) => tag.startsWith("to-de-reality")));
  assert.ok(observatory.subjectSelector.some((tag) => tag.startsWith("to-de-reality")));
  assert.ok(!selector.some((tag) => tag.includes("xhttp")));
});

test("deprecated combined relay excludes high-port XHTTP H2", async () => {
  const config = await ruCombinedServerConfig(mockPool, secure);
  const balancers = config.routing as { balancers: Array<{ selector: string[] }> };
  const selector = balancers.balancers[0].selector;

  assert.ok(!selector.some((tag) => tag.includes("xhttp-h2")));
});

test("US relay selector contains only transports proven stable by the health matrix", async () => {
  const config = await regionalRelayServerConfig(mockPool, secure);
  const outbounds = config.outbounds as Array<{ tag: string; streamSettings: any; settings?: any }>;

  assert.deepEqual(
    outbounds.filter((outbound) => outbound.tag.startsWith("to-us-")).map((outbound) => outbound.tag),
    ["to-us-cdn2"],
    "VUSA relay must not select diagnostic transports that are absent from the stable health set",
  );
});

test("DE relay selector excludes high-port XHTTP H2", async () => {
  const config = await ruServerConfig(mockPool, secure);
  const balancers = config.routing as { balancers: Array<{ selector: string[] }> };
  assert.ok(!balancers.balancers[0].selector.includes("to-de-xhttp-h2"));
  const observatory = config.observatory as { subjectSelector: string[] };
  assert.ok(!observatory.subjectSelector.includes("to-de-xhttp-h2"));
});

function smartAivpnFixture(flags: Record<string, unknown> = {}): SecureConfig {
  const fixture = structuredClone(secure);
  Object.assign(fixture.server_configs.ru, {
    fi_transport: "hysteria2", fi_address: "192.0.2.10", fi_hysteria_auth: "test-fi-auth",
    fi_hysteria_sni: "fi.example.test", fi_hysteria_port: 25443,
    us_transport: "hysteria2", us_address: "us.example.test", us_connect_address: "192.0.2.20",
    us_hysteria_auth: "test-us-auth", us_hysteria_sni: "us.example.test",
    us_tcp_socks_address: "192.0.2.30", us_tcp_socks_port: 1086,
    de_connect_address: "192.0.2.40", de_hup_path: "/test-hup",
    us_cdn2_address: "us-cdn.example.test", us_cdn2_path: "/test-cdn2",
    us_relay_uuid: "22222222-2222-2222-2222-222222222222",
  });
  fixture.server_configs["regional-relays"] = flags;
  return fixture;
}

type TestConfig = Record<string, any>;
function relayRules(config: TestConfig, tag: string): TestConfig[] {
  return config.routing.rules.filter((rule: TestConfig) => rule.inboundTag?.includes(tag));
}
function taggedOutbound(config: TestConfig, tag: string): TestConfig {
  const result = config.outbounds.find((outbound: TestConfig) => outbound.tag === tag);
  assert.ok(result, `missing outbound ${tag}`);
  return result;
}
function expectedViaAivpn(source: TestConfig, tag: string): TestConfig {
  const clone = structuredClone(source);
  clone.tag = tag;
  clone.streamSettings = { ...clone.streamSettings,
    sockopt: { ...clone.streamSettings?.sockopt, dialerProxy: "to-fi-aivpn" } };
  return clone;
}

test("Smart AIVPN is opt-in only in regional-relays and one false flag restores the complete baseline", async () => {
  const baseline = await regionalRelayServerConfig(mockPool, smartAivpnFixture());
  for (const flags of [{ smart_aivpn_enabled: false }, { smart_aivpn_us_udp: true },
    { smart_aivpn_enabled: false, smart_aivpn_us_udp: true }]) {
    assert.deepEqual(await regionalRelayServerConfig(mockPool, smartAivpnFixture(flags)), baseline);
  }
  const legacy = smartAivpnFixture();
  Object.assign(legacy.server_configs.ru, { smart_aivpn_enabled: true, smart_aivpn_us_udp: true });
  assert.deepEqual(await regionalRelayServerConfig(mockPool, legacy), baseline);
});

test("Smart AIVPN rejects malformed flags even when disabled", async () => {
  for (const key of ["smart_aivpn_enabled", "smart_aivpn_us_udp"]) {
    for (const value of [undefined, null, "true", "false", 0, 1, [], {}]) {
      for (const enabled of [false, true]) {
        const fixture = smartAivpnFixture({ smart_aivpn_enabled: enabled, [key]: value });
        await assert.rejects(() => regionalRelayServerConfig(mockPool, fixture), new RegExp(`${key} must be a boolean`));
      }
    }
  }
});

test("Smart AIVPN changes only Smart terminal paths, preserving Full, FIN, auth, and country exits", async () => {
  const baseline = await regionalRelayServerConfig(mockPool, smartAivpnFixture()) as TestConfig;
  const fixture = smartAivpnFixture({ smart_aivpn_enabled: true });
  const originalFixture = structuredClone(fixture);
  const config = await regionalRelayServerConfig(mockPool, fixture) as TestConfig;
  assert.deepEqual(fixture, originalFixture);
  assert.deepEqual(config.inbounds, baseline.inbounds);
  assert.deepEqual(config.routing.balancers, baseline.routing.balancers);
  assert.deepEqual(config.observatory, baseline.observatory);
  for (const original of baseline.outbounds) assert.deepEqual(taggedOutbound(config, original.tag), original);
  for (const tag of ["full-de-relay", "full-us-relay", "fi-helsinki-relay"]) {
    assert.deepEqual(relayRules(config, tag), relayRules(baseline, tag));
  }
  for (const tag of ["smart-de-relay", "smart-us-relay"]) {
    assert.deepEqual(relayRules(config, tag).slice(1, 4), relayRules(baseline, tag).slice(1, 4));
  }
  assert.deepEqual(taggedOutbound(config, "to-fi-aivpn"), {
    tag: "to-fi-aivpn", protocol: "socks", settings: { servers: [{ address: "127.0.0.1", port: 21080 }] },
  });
  const deClone = taggedOutbound(config, "smart-de-httpupgrade-via-aivpn");
  assert.deepEqual(deClone, expectedViaAivpn(taggedOutbound(baseline, "to-de-httpupgrade"), deClone.tag));
  const usClone = taggedOutbound(config, "smart-us-socks-via-aivpn");
  assert.deepEqual(usClone, expectedViaAivpn(taggedOutbound(baseline, "to-us-socks-via-fi"), usClone.tag));
  assert.equal(relayRules(config, "smart-de-relay").at(-1)?.outboundTag, deClone.tag);
  assert.equal(relayRules(config, "smart-de-relay").at(-1)?.balancerTag, undefined);
  for (const [tag, target] of [["smart-de-relay", deClone.tag], ["smart-us-relay", usClone.tag]]) {
    const [probe] = relayRules(config, tag);
    assert.deepEqual(probe.domain, ["full:speed.cloudflare.com"]);
    assert.equal(probe.port, "443");
    assert.equal(probe.outboundTag, target);
  }
  assert.equal(relayRules(config, "smart-us-relay").find((r) => r.network === "tcp" && !r.domain)?.outboundTag, usClone.tag);
  assert.equal(relayRules(config, "smart-us-relay").find((r) => r.network === "udp")?.outboundTag, "to-us-hysteria2");
  assert.deepEqual(config.outbounds.slice(baseline.outbounds.length).map((o: TestConfig) => o.tag),
    ["to-fi-aivpn", "smart-de-httpupgrade-via-aivpn", "smart-us-socks-via-aivpn"]);
  assert.ok(!config.routing.rules.some((rule: TestConfig) => rule.outboundTag === "to-fi-aivpn"));
  deClone.settings.vnext[0].users[0].id = "changed-test-clone";
  usClone.streamSettings.sockopt.dialerProxy = "changed-test-clone";
  assert.deepEqual(taggedOutbound(config, "to-de-httpupgrade"), taggedOutbound(baseline, "to-de-httpupgrade"));
  assert.deepEqual(taggedOutbound(config, "to-us-socks-via-fi"), taggedOutbound(baseline, "to-us-socks-via-fi"));
});

test("Smart US UDP opt-in clones only the existing CDN2 transport while retaining the US final hop", async () => {
  const fixture = smartAivpnFixture({ smart_aivpn_enabled: true, smart_aivpn_us_udp: true });
  const config = await regionalRelayServerConfig(mockPool, fixture) as TestConfig;
  const source = usMultiOutbounds({ ...fixture.server_configs.ru, ...fixture.server_configs["regional-relays"] }, fixture.defaults)
    .outbounds.find((outbound) => outbound.tag === "to-us-cdn2");
  assert.ok(source);
  const clone = taggedOutbound(config, "smart-us-cdn2-via-aivpn");
  assert.deepEqual(clone, expectedViaAivpn(source, clone.tag));
  assert.equal(clone.settings.vnext[0].address, "us-cdn.example.test");
  assert.equal(clone.streamSettings.wsSettings.path, "/test-cdn2");
  assert.equal(clone.mux, undefined);
  assert.equal(relayRules(config, "smart-us-relay").find((r) => r.network === "udp")?.outboundTag, clone.tag);
  assert.equal(relayRules(config, "full-us-relay").find((r) => r.network === "udp")?.outboundTag, "to-us-hysteria2");
  assert.ok(!config.outbounds.some((o: TestConfig) => /smart-us-(?:xhttp|grpc|reality|httpupgrade)/.test(o.tag)));
});

test("Smart AIVPN refuses to invent a US TCP exit when the existing SOCKS route is absent", async () => {
  const fixture = smartAivpnFixture({ smart_aivpn_enabled: true });
  delete fixture.server_configs.ru.us_tcp_socks_address;
  await assert.rejects(() => regionalRelayServerConfig(mockPool, fixture), /requires the existing US TCP SOCKS/);
});

test("real generated Smart configs project to the complete unmodified baseline on HAOS and server44", async () => {
  const baseline = await regionalRelayServerConfig(mockPool, smartAivpnFixture());
  const configs = await Promise.all([
    {}, { smart_aivpn_enabled: true }, { smart_aivpn_enabled: true, smart_aivpn_us_udp: true },
  ].map((flags) => regionalRelayServerConfig(mockPool, smartAivpnFixture(flags))));
  const script = fileURLToPath(new URL("../scripts/regional-relay-host.py", import.meta.url));
  const result = spawnSync("python3", ["-c", `
import importlib.util, json, sys
spec = importlib.util.spec_from_file_location("relay_host_test", sys.argv[1])
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
data = json.load(sys.stdin)
for node in module.NODES.values():
    expected = module.prepare(data["baseline"], node)
    for config in data["configs"]:
        assert module.prepare(config, node) == expected, "generated host projection changed the baseline"
print("six generated host projections match")
`, script], { input: JSON.stringify({ baseline, configs }), encoding: "utf8", timeout: 10000, maxBuffer: 1024 * 1024 });
  assert.equal(result.status, 0, result.stderr || result.error?.message);
  assert.match(result.stdout, /six generated host projections match/);
});

test("regional Xray CLI generator uses the selected native route policy without fallback", async () => {
  const name = "regional-relays";
  await assert.rejects(serverConfig(mockPool, secure, name, {
    plannerBinary: "/__missing_bez_regional_route_fixture__/bez-plan",
  }), /native Xray regional route planner failed/);
  const plannerBinary = process.env.BEZ_TEST_PLAN_BIN;
  if (!plannerBinary) return;
  for (const socks of [false, true]) {
    for (const proxy5 of [false, true]) {
      for (const smart of [false, true]) {
        if (smart && !socks) continue;
        for (const udp of [false, true]) {
          const fixture = smartAivpnFixture({
            proxy5_us_auto_enabled: proxy5, smart_aivpn_enabled: smart, smart_aivpn_us_udp: udp,
          });
          if (!socks) delete fixture.server_configs.ru.us_tcp_socks_address;
          assert.equal(
            JSON.stringify(await serverConfig(mockPool, fixture, name, { plannerBinary })),
            JSON.stringify(await serverConfig(mockPool, fixture, name, {})),
            JSON.stringify({ socks, proxy5, smart, udp }),
          );
        }
      }
    }
  }
});
