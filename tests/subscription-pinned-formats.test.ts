import test from "node:test";
import assert from "node:assert/strict";
import { Buffer } from "node:buffer";
import { execFileSync } from "node:child_process";
import { mkdtempSync, writeFileSync, rmSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { Endpoint } from "../src/types.js";
import type { SecureConfig } from "../src/secure-config.js";
import type { EndpointHealth } from "../src/repository.js";
import {
  happJsonSubscription,
  macosXraySubscription,
  orderAccountSubscriptionEndpoints,
  plainSubscription,
  singBoxSubscription,
  v2raySubscription,
  type ClientBundle,
} from "../src/subscriptions.js";

const secure: SecureConfig = {
  defaults: {
    fingerprint: "chrome",
    flow: "xtls-rprx-vision",
    sni: "example.net",
    domain_strategy: "AsIs",
  },
  nodes: [],
  server_configs: {},
};
const now = Date.parse("2026-11-08T00:00:00Z");
const uuid = "00000000-0000-4000-8000-000000000000";
const relay: Endpoint = {
  id: "smart-de-relay", label: "Smart DE", kind: "vless-reality",
  address: "198.51.100.5", port: 443, profile_id: "smart-de-relay",
  enabled: true, sort_order: 0,
  config: {
    public_catalog: true,
    public_key: Buffer.alloc(32, 1).toString("base64url"),
    short_id: "0123456789abcdef", sni: "relay.example.net",
  },
};
const hy2: Endpoint = {
  id: "us-hysteria2", label: "VUSA Hysteria 2", kind: "hysteria2",
  address: "vusa.example.com", port: 443, profile_id: "us-hysteria2",
  enabled: true, sort_order: 1,
  config: { public_catalog: true, subscription_pinned: true, sni: "vusa.example.com" },
};
const cdn: Endpoint = {
  id: "us-cloudflare", label: "VUSA CDN", kind: "vless-ws",
  address: "vusa-cdn.example.net", port: 443, profile_id: "us-cloudflare",
  enabled: true, sort_order: 2,
  config: {
    public_catalog: true, subscription_pinned: true,
    query: {
      type: "ws", security: "tls", sni: "vusa-cdn.example.net",
      host: "vusa-cdn.example.net", path: "/fixture-ws",
    },
  },
};
function bundle(endpoints: Endpoint[]): ClientBundle {
  return {
    accountId: "fixture-account", clientId: "fixture-client",
    displayName: "Fixture", login: "fixture", token: "fixture-token",
    xrayUuid: uuid, endpoints,
  };
}
function health(endpoint: Endpoint, passed: number): EndpointHealth {
  return {
    endpoint_id: endpoint.id, latency_ms: 100, speed_mbps: 10,
    exit_ip: "198.51.100.10", pass_count: passed, fail_count: 22 - passed,
    sites: [], checked_at: new Date(now - 60_000).toISOString(),
  };
}
function selectedEndpoints(endpoints: Endpoint[]): Endpoint[] {
  return orderAccountSubscriptionEndpoints(
    endpoints,
    endpoints.map((endpoint) => ({
      endpointId: endpoint.id, score: endpoint.id === cdn.id ? 100 : 50,
      passed: 20, effectiveObservations: 22, endpointFailures: 2, runnerErrors: 0,
      telegramMedianMs: 100, telegramP95Ms: 200,
    })),
    endpoints.map((endpoint) => health(endpoint, endpoint.id === cdn.id ? 0 : 20)),
    "all",
    now,
  );
}
function outbounds(profile: Record<string, unknown>): Record<string, any>[] {
  return profile.outbounds as Record<string, any>[];
}
function activeOutbounds(profile: Record<string, unknown>): Record<string, any>[] {
  return outbounds(profile).filter((outbound) =>
    outbound.protocol !== "freedom" && outbound.protocol !== "blackhole");
}

test("native Xray accepts generated AUTO with public HY2 and relay", { skip: !existsSync("/usr/local/bin/xray") }, () => {
  const dir = mkdtempSync(join(tmpdir(), "vpn-auto-xray-"));
  try {
    const file = join(dir, "fixture.json");
    // Minimal protobuf GeoSiteList/GeoIPList with synthetic RU entries.
    const field = (n: number, data: Buffer) => Buffer.concat([Buffer.from([n * 8 + 2, data.length]), data]);
    const domain = Buffer.concat([Buffer.from([8, 2]), field(2, Buffer.from("fixture.ru"))]);
    const site = Buffer.concat([field(1, Buffer.from("CATEGORY-RU")), field(2, domain)]);
    const cidr = Buffer.concat([field(1, Buffer.from([192, 0, 2, 0])), Buffer.from([16, 24])]);
    const ip = Buffer.concat([field(1, Buffer.from("RU")), field(2, cidr)]);
    writeFileSync(join(dir, "geosite.dat"), field(1, site));
    writeFileSync(join(dir, "geoip.dat"), field(1, ip));
    writeFileSync(file, JSON.stringify(happJsonSubscription(bundle([relay, hy2]), secure, { rules: [] })[0]));
    execFileSync("/usr/local/bin/xray", ["run", "-test", "-config", file], {
      env: { ...process.env, XRAY_LOCATION_ASSET: dir }, stdio: "pipe",
    });
  } catch (error: any) {
    throw new Error(String(error.stdout) + String(error.stderr));
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test("Sing-box AUTO probes public HY2 while manual pinned transports remain selectable", () => {
  const selected = selectedEndpoints([cdn, hy2]);
  assert.deepEqual(selected.map((endpoint) => endpoint.id), [hy2.id, cdn.id]);
  const generated = singBoxSubscription(bundle(selected), secure, { mode: "all" });
  const selector = outbounds(generated).find((outbound) => outbound.tag === "proxy")!;
  assert.deepEqual(selector.outbounds, ["auto", hy2.id, cdn.id]);
  assert.equal(selector.default, "auto");
  const auto = outbounds(generated).find((outbound) => outbound.tag === "auto")!;
  assert.equal(auto.type, "urltest");
  assert.deepEqual(auto.outbounds, [hy2.id]);
  assert.equal(auto.url, "https://www.gstatic.com/generate_204");
  assert.equal(auto.interval, "30s");
  assert.equal(auto.tolerance, 50);
});

test("Sing-box RU AUTO includes declared relay and excludes private or disabled candidates", () => {
  const nl = { ...relay, id: "nl-entry", config: { ...relay.config, relay_entry: true } };
  const privateHy = { ...hy2, id: "private-hy", config: { public_catalog: false } };
  const disabledHy = { ...hy2, id: "disabled-hy", enabled: false };
  const generated = singBoxSubscription(bundle([nl, hy2, privateHy, disabledHy, cdn]), secure, { mode: "ru", publicBaseUrl: "https://example.org" });
  const all = outbounds(generated);
  assert.deepEqual(all.find(outbound => outbound.tag === "auto")!.outbounds, [nl.id, hy2.id]);
  assert.ok(all.find(outbound => outbound.tag === "proxy")!.outbounds.includes(cdn.id));
  const route = generated.route as { rules: Array<Record<string, any>>; final: string };
  assert.ok(route.rules.some(rule => rule.ip_is_private && rule.outbound === "direct"));
  assert.ok(route.rules.some(rule => rule.rule_set === "geosite-ru" && rule.outbound === "direct"));
  assert.ok(route.rules.some(rule => rule.rule_set === "geoip-ru" && rule.outbound === "direct"));
  assert.equal(route.final, "proxy");
});

test("macOS preserves a new CDN hostname and its WebSocket TLS settings", () => {
  const generated = macosXraySubscription(bundle([hy2, cdn]), secure, { rules: [] }, "all");
  const outbound = activeOutbounds(generated).find((item) => item.tag === cdn.id);
  assert.ok(outbound, "the CDN route must survive an unknown hostname");
  assert.equal(outbound.settings.vnext[0].address, cdn.address);
  assert.notEqual(outbound.settings.vnext[0].address, "192.0.2.10");
  assert.equal(outbound.streamSettings.tlsSettings.serverName, cdn.address);
  assert.deepEqual(outbound.streamSettings.tlsSettings.alpn, ["http/1.1"]);
  assert.equal(outbound.streamSettings.wsSettings.host, cdn.address);
  assert.equal(outbound.streamSettings.wsSettings.path, "/fixture-ws");
});

test("Happ AUTO uses public HY2 and exposes pinned HY2 and CDN separately", () => {
  const profiles = happJsonSubscription(bundle([relay, hy2, cdn]), secure, { rules: [] });
  assert.equal(profiles.length, 3);
  assert.equal(profiles[0].remarks, "⚡ Авто · стабильный");
  assert.deepEqual(new Set(activeOutbounds(profiles[0]).map((outbound) => outbound.tag)), new Set([hy2.id]));
  const autoRouting = profiles[0].routing as { domainStrategy: string; rules: Record<string, any>[] };
  assert.equal(autoRouting.domainStrategy, "IPIfNonMatch");
  assert.deepEqual(autoRouting.rules.slice(0, 2), [
    { type: "field", domain: ["geosite:category-ru"], outboundTag: "direct" },
    { type: "field", ip: ["geoip:ru"], outboundTag: "direct" },
  ]);
  assert.ok(autoRouting.rules.some(rule => rule.outboundTag === "direct" && (rule.domain as string[] | undefined)?.includes("domain:google.com")));
  assert.ok(autoRouting.rules.some(rule => rule.outboundTag === "direct" && (rule.ip as string[] | undefined)?.includes("8.8.8.8")));
  const aiProxyIndex = autoRouting.rules.findIndex(rule => rule.balancerTag === "bez-ai-us");
  const googleDirectIndex = autoRouting.rules.findIndex(rule => (rule.domain as string[] | undefined)?.includes("domain:google.com"));
  assert.ok(googleDirectIndex >= 0 && googleDirectIndex < aiProxyIndex, "Google direct precedes AI proxy");
  assert.deepEqual(profiles.slice(1).map((profile) => profile.remarks), [hy2.label, cdn.label]);
  assert.deepEqual(profiles.slice(1).map((profile) =>
    activeOutbounds(profile).map((outbound) => outbound.tag)), [[hy2.id], [cdn.id]]);
});

test("Happ manual VUSA profiles route private addresses directly and all other TCP/UDP to one exit", () => {
  const profiles = happJsonSubscription(bundle([relay, hy2, cdn]), secure, { rules: [] }).slice(1);
  assert.equal(profiles.length, 2);
  for (const profile of profiles) {
    const active = activeOutbounds(profile);
    assert.equal(active.length, 1);
    const routing = profile.routing as { rules: Record<string, any>[]; balancers?: unknown };
    assert.equal(routing.domainStrategy, "IPIfNonMatch");
    assert.equal(routing.rules[0].outboundTag, "direct");
    assert.ok(routing.rules[0].ip.includes("10.0.0.0/8"));
    assert.deepEqual(routing.rules[1], {
      type: "field", domain: ["domain:google.com", "domain:google.ru"], outboundTag: "direct",
    });
    assert.deepEqual(routing.rules[2], {
      type: "field", ip: ["8.8.8.8"], outboundTag: "direct",
    });
    assert.deepEqual(routing.rules[3], {
      type: "field", domain: ["geosite:category-ru"], outboundTag: "direct",
    });
    assert.deepEqual(routing.rules[4], {
      type: "field", ip: ["geoip:ru"], outboundTag: "direct",
    });
    assert.deepEqual(routing.rules.at(-1), {
      type: "field", network: "tcp,udp", outboundTag: active[0].tag,
    });
    assert.equal(routing.balancers, undefined);
    assert.equal(profile.observatory, undefined);
    assert.ok(!outbounds(profile).some((outbound) => outbound.protocol === "blackhole"));
  }
  const hysteria = activeOutbounds(profiles[0])[0];
  assert.equal(hysteria.protocol, "hysteria");
  assert.equal(hysteria.settings.version, 2);
  assert.equal(hysteria.streamSettings.network, "hysteria");
  assert.equal(hysteria.streamSettings.hysteriaSettings.auth, uuid);
  assert.notEqual(hysteria.streamSettings.tlsSettings.allowInsecure, true);
  const websocket = activeOutbounds(profiles[1])[0];
  assert.equal(websocket.protocol, "vless");
  assert.equal(websocket.settings.vnext[0].address, cdn.address);
  assert.equal(websocket.settings.vnext[0].users[0].id, uuid);
});

test("Happ manual profiles retain health order despite contradictory historical quality", () => {
  const selected = selectedEndpoints([relay, cdn, hy2]);
  const profiles = happJsonSubscription(bundle(selected), secure, { rules: [] }, [
    { endpointId: cdn.id, observations: 100, reliability: 100, latencyMs: 1, mbps: 100 },
    { endpointId: hy2.id, observations: 100, reliability: 10, latencyMs: 100, mbps: 10 },
  ]);
  assert.deepEqual(profiles.slice(1).map((profile) =>
    activeOutbounds(profile)[0].tag), [hy2.id, cdn.id]);
});

test("Happ manual profiles deduplicate pins and never duplicate a pinned relay", () => {
  const pinnedRelay = { ...relay, config: { ...relay.config, subscription_pinned: true } };
  const endpoints = [pinnedRelay, hy2, cdn, hy2, cdn, pinnedRelay];
  const snapshot = structuredClone(endpoints);
  const profiles = happJsonSubscription(bundle(endpoints), secure, { rules: [] });
  assert.deepEqual(profiles.map((profile) =>
    activeOutbounds(profile).map((outbound) => outbound.tag)), [[hy2.id], [hy2.id], [cdn.id]]);
  assert.deepEqual(endpoints, snapshot, "rendering must not mutate the catalog");
});

test("Happ manual profiles exclude disabled, private, implicit and incompatible pins", () => {
  const endpoints: Endpoint[] = [
    relay,
    { ...hy2, enabled: false },
    { ...hy2, id: "private-diagnostic", config: { subscription_pinned: true, public_catalog: false } },
    { ...hy2, id: "us-string-pin", config: { subscription_pinned: "true", public_catalog: true } },
    { ...cdn, config: { ...cdn.config, subscription_pinned: false } },
    { ...hy2, id: "us-wireguard", kind: "wireguard" },
  ];
  const profiles = happJsonSubscription(bundle(endpoints), secure, { rules: [] });
  assert.equal(profiles.length, 1);
  assert.deepEqual(new Set(activeOutbounds(profiles[0]).map((outbound) => outbound.tag)), new Set(["us-string-pin"]));
});

test("Happ preserves the existing single AUTO contract when no direct route is pinned", () => {
  const endpoints = [relay, ...[hy2, cdn].map((endpoint) => ({
    ...endpoint, config: { ...endpoint.config, subscription_pinned: false },
  }))];
  const profiles = happJsonSubscription(bundle(endpoints), secure, { rules: [] });
  assert.equal(profiles.length, 1);
  assert.equal(profiles[0].remarks, "⚡ Авто · стабильный");
});

test("Happ builds AUTO from public HY2 even without a relay", () => {
  const profiles = happJsonSubscription(bundle([hy2, cdn]), secure, { rules: [] });
  assert.deepEqual(profiles.map((profile) => profile.remarks), ["⚡ Авто · стабильный", hy2.label, cdn.label]);
  assert.ok(profiles.slice(1).every((profile) => profile.observatory === undefined));
  assert.deepEqual(profiles.slice(1).map((profile) =>
    activeOutbounds(profile).map((outbound) => outbound.tag)), [[hy2.id], [cdn.id]]);
});

test("plain and base64 subscriptions keep both pinned VUSA transports", () => {
  const client = bundle(selectedEndpoints([hy2, cdn]));
  const plain = plainSubscription(client, secure);
  const links = plain.trim().split("\n");
  assert.equal(links.length, 2);
  assert.match(links[0], /^hy2:\/\//);
  assert.match(links[1], /^vless:\/\//);
  assert.ok(links[1].includes(cdn.address));
  assert.equal(Buffer.from(v2raySubscription(client, secure), "base64").toString("utf8"), plain);
});
