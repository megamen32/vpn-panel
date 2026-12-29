import test from "node:test";
import assert from "node:assert/strict";
import { Buffer } from "node:buffer";
import { isIP } from "node:net";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { Endpoint } from "../src/types.js";
import type { ClientBundle } from "../src/subscriptions.js";
import type { SmartDnsPolicy } from "../src/smart-dns-policy.js";
import {
  happRoutingLink,
  happJsonSubscription,
  happDeeplink,
  v2boxDeeplink,
  v2boxManagedSubscriptionUrl,
  announceHeader,
  linkSlots,
  plainSubscription,
  singBoxSubscription,
  macosSingBoxSubscription,
  v2raySubscription,
  xrayClientSubscription,
  macosXraySubscription,
  vlessLink,
  orderPublicSubscriptionEndpoints,
} from "../src/subscriptions.js";
import type { VpnTestEndpointScore } from "../src/vpn-test-telemetry.js";
import type { SecureConfig } from "../src/secure-config.js";

function decodeHappRoutingLink(link: string): Record<string, unknown> {
  const match = link.match(/^happ:\/\/routing\/(?:add|onadd)\/(.+)$/);
  assert.ok(match);
  return JSON.parse(Buffer.from(match[1], "base64").toString("utf8"));
}

const secure: SecureConfig = {
  defaults: {
    fingerprint: "firefox",
    flow: "xtls-rprx-vision",
    sni: "ya.ru",
    domain_strategy: "IPIfNonMatch",
  },
  nodes: [],
  server_configs: {},
};

const endpoints: Endpoint[] = [
  {
    id: "smart-de-relay",
    label: "Smart DE",
    kind: "vless-reality",
    address: "192.0.2.17",
    port: 443,
    profile_id: "smart-de-relay",
    enabled: true,
    sort_order: 0,
    config: { public_key: "ru-pbk", short_id: "ru-sid", sni: "smart-de.runet.example.com" },
  },
  {
    id: "full-de-relay",
    label: "Full DE",
    kind: "vless-reality",
    address: "192.0.2.17",
    port: 443,
    profile_id: "full-de-relay",
    enabled: true,
    sort_order: 1,
    config: { public_key: "ru-pbk", short_id: "ru-sid", sni: "full-de.runet.example.com" },
  },
  {
    id: "smart-us-relay",
    label: "Smart US",
    kind: "vless-reality",
    address: "192.0.2.17",
    port: 443,
    profile_id: "smart-us-relay",
    enabled: true,
    sort_order: 2,
    config: { public_key: "ru-pbk", short_id: "ru-sid", sni: "smart-us.runet.example.com" },
  },
  {
    id: "full-us-relay",
    label: "Full US",
    kind: "vless-reality",
    address: "192.0.2.17",
    port: 443,
    profile_id: "full-us-relay",
    enabled: true,
    sort_order: 3,
    config: { public_key: "ru-pbk", short_id: "ru-sid", sni: "full-us.runet.example.com" },
  },
  {
    id: "de-httpupgrade",
    label: "DE-HTTPUpgrade",
    kind: "vless-httpupgrade",
    address: "vpn2.example.com",
    port: 443,
    profile_id: "de-httpupgrade",
    enabled: true,
    sort_order: 0,
    config: {
      query: {
        security: "tls",
        type: "httpupgrade",
        path: "/httpupgrade",
        host: "vpn2.example.com",
        sni: "vpn2.example.com",
        fp: "chrome",
      },
    },
  },
  {
    id: "ru-full-relay",
    label: "RU-full-relay",
    kind: "vless-reality",
    address: "runet.example.com",
    port: 23444,
    profile_id: "ru-full-relay",
    enabled: true,
    sort_order: 1,
    config: { public_key: "ru-pbk", short_id: "ru-sid" },
  },
  {
    id: "ru-smart-relay",
    label: "RU-smart-relay",
    kind: "vless-reality",
    address: "runet.example.com",
    port: 23445,
    profile_id: "ru-smart-relay",
    enabled: true,
    sort_order: 2,
    config: { public_key: "ru-pbk", short_id: "ru-sid" },
  },
  {
    id: "de-xhttp",
    label: "DE-XHTTP fallback",
    kind: "vless-xhttp",
    address: "vpn2.example.com",
    port: 443,
    profile_id: "de-xhttp",
    enabled: true,
    sort_order: 3,
    config: {
      query: {
        security: "tls",
        type: "xhttp",
        path: "/xhttp",
        host: "vpn2.example.com",
        sni: "vpn2.example.com",
        fp: "chrome",
        mode: "auto",
      },
    },
  },
  {
    id: "de-cdn",
    label: "DE-CDN fallback",
    kind: "vless-ws",
    address: "vpn2.example.com",
    port: 443,
    profile_id: "de-cdn",
    enabled: true,
    sort_order: 4,
    config: {
      query: {
        security: "tls",
        type: "ws",
        path: "/cdn-ws",
        host: "vpn2.example.com",
        sni: "vpn2.example.com",
        fp: "chrome",
      },
    },
  },
];

const bundle: ClientBundle = {
  accountId: "1",
  clientId: "1",
  displayName: "Nikita",
  login: "nikita",
  xrayUuid: "a5c1b3e1-6fc9-4573-ada5-5022d4fc4b6b",
  token: "token",
  endpoints,
};

/**
 * Production reads a client's endpoints through `endpointsForClient`, which is
 * the only place that applies the publication policy (catalog curation, the
 * measured-health gate and the publish-all fallback). Renderer tests must draw
 * the same selected bundle instead of the raw assignment list.
 */
function bundleAfterPolicy(scores: readonly VpnTestEndpointScore[] = []): ClientBundle {
  return { ...bundle, endpoints: orderPublicSubscriptionEndpoints(bundle.endpoints, scores) };
}

const smartDnsPolicy: SmartDnsPolicy = {
  defaultRoute: "proxy",
  localDefaultRoute: "direct",
  directSuffixes: ["ru", "local"],
  directDomains: ["localhost"],
  proxySuffixes: ["openai.com", "claude.ai"],
  proxyDomains: ["api.openai.com"],
  localProxySuffixes: ["telegram.org", "youtube.com"],
  localProxyDomains: ["api.telegram.org"],
  vusaProxySuffixes: ["antigravity.google"],
  vusaProxyDomains: ["vusa.example"],
};

const macPolicy: SmartDnsPolicy = {
  defaultRoute: "proxy",
  localDefaultRoute: "direct",
  directSuffixes: ["ru", "local"],
  directDomains: ["vpn2.example.com"],
  proxySuffixes: ["chatgpt.com", "claude.ai"],
  proxyDomains: ["api.openai.com"],
  localProxySuffixes: ["telegram.org"],
  localProxyDomains: ["api.telegram.org"],
  vusaProxySuffixes: ["antigravity.google"],
  vusaProxyDomains: [],
};

test("Happ exposes one Hysteria2 AUTO profile and leaves VLESS relays manual", () => {
  const hy2: Endpoint = {
    ...endpoints[0], id: "de-hysteria2", label: "Germany Hysteria2", kind: "hysteria2",
    address: "192.0.2.16", port: 24444,
    config: { public_catalog: true, sni: "vpn2.example.test" },
  };
  const profiles = happJsonSubscription({ ...bundle, endpoints: [...bundle.endpoints, hy2] }, secure, smartDnsPolicy, [
    { endpointId: "de-cdn", observations: 100, reliability: 100, latencyMs: 300, mbps: 25 },
    { endpointId: "smart-us-relay", observations: 100, reliability: 99, latencyMs: 180, mbps: 35 },
    { endpointId: "full-us-relay", observations: 100, reliability: 98, latencyMs: 200, mbps: 25 },
    { endpointId: "de-hysteria2", observations: 100, reliability: 100, latencyMs: 80, mbps: 50 },
  ]);
  assert.equal(profiles.length, 1);
  assert.equal(profiles[0].remarks, "⚡ Авто · стабильный");
  assert.match(JSON.stringify(profiles[0].meta), /Автоматический выбор/);
  const routing = profiles[0].routing as { balancers: { selector: string[]; fallbackTag: string }[] };
  assert.ok(routing.balancers.length > 0);
  assert.equal(routing.balancers[0].fallbackTag, "de-hysteria2");
  const observed = (profiles[0].observatory as { subjectSelector: string[] }).subjectSelector;
  assert.deepEqual(observed, ["de-hysteria2"]);
  assert.ok(!observed.includes("de-cdn"));
  assert.ok(!observed.includes("direct"));
});

test("Happ AUTO never silently bypasses the Russian hop with a direct foreign endpoint", () => {
  const direct = endpoints.find((endpoint) => endpoint.id === "de-cdn")!;
  assert.throws(
    () => happJsonSubscription({ ...bundle, endpoints: [direct] }, secure, smartDnsPolicy),
    /No verified Russian relay hop/,
  );
});

test("Happ AUTO observes Finland Hysteria2 instead of excluding it from health probes", () => {
  const finland = { ...endpoints.find((endpoint) => endpoint.kind === "vless-reality")!, id: "fi-helsinki-relay", kind: "hysteria2" as const, address: "198.51.100.77", port: 24443, label: "Finland", config: { public_catalog: true, sni: "fi.example.test" } };
  const profiles = happJsonSubscription({ ...bundle, endpoints: [...bundle.endpoints, finland] }, secure, smartDnsPolicy);
  const observed = (profiles[0].observatory as { subjectSelector: string[] }).subjectSelector;
  assert.deepEqual(observed, ["fi-helsinki-relay"]);
  assert.equal(profiles.length, 1);
});

test("Happ AUTO uses only configured Hysteria2 transports with deterministic cold start", () => {
  const finland: Endpoint = {
    ...endpoints[0],
    id: "fi-helsinki-relay",
    label: "Finland Hysteria2",
    kind: "hysteria2",
    address: "192.0.2.16",
    port: 24444,
    config: { sni: "fi-vpn.example.com" },
  };
  const selected = [endpoints[0], endpoints[2], finland];
  const auto = happJsonSubscription({ ...bundle, endpoints: selected }, secure, smartDnsPolicy)[0];
  const active = (auto.outbounds as Array<Record<string, unknown>>)
    .filter((outbound) => outbound.protocol !== "freedom" && outbound.protocol !== "blackhole")
    .map((outbound) => outbound.tag);
  const all = (auto.routing as { balancers: Array<{ tag: string; selector: string[]; fallbackTag: string }> }).balancers
    .find((balancer) => balancer.tag === "bez-all");
  assert.deepEqual(new Set(active), new Set([finland.id]));
  assert.ok(all);
  assert.deepEqual(new Set(all.selector), new Set([finland.id]));
  assert.equal(all.fallbackTag, finland.id);
});

test("AUTO retains Russian direct and uses public HY2 without VLESS relays", () => {
  const hy2: Endpoint = { ...endpoints[0], id: "us-hysteria2", kind: "hysteria2", config: { public_catalog: true, sni: "example.org" } };
  const relay: Endpoint = { ...endpoints[0], id: "nl-entry", config: { ...endpoints[0].config, relay_entry: true, public_catalog: true } };
  const auto = happJsonSubscription({ ...bundle, endpoints: [endpoints[0], hy2, relay] }, secure, smartDnsPolicy, [
    { endpointId: "nl-entry", observations: 20, reliability: 99, latencyMs: 50, mbps: 10 },
    { endpointId: "us-hysteria2", observations: 20, reliability: 98, latencyMs: 60, mbps: 10 },
  ])[0];
  const routing = auto.routing as { rules: Array<Record<string, any>>; balancers: Array<{ tag: string; selector: string[]; fallbackTag: string }> };
  const all = routing.balancers.find(b => b.tag === "bez-all")!;
  assert.deepEqual(new Set(all.selector), new Set([hy2.id]));
  assert.equal(all.fallbackTag, hy2.id);
  assert.ok(routing.rules.some(r => r.outboundTag === "direct" && r.domain?.includes("geosite:category-ru")));
  assert.ok(routing.rules.some(r => r.outboundTag === "direct" && r.ip?.includes("geoip:ru")));
  assert.ok(routing.balancers.find(b => b.tag === "bez-ai-us")!.selector.includes("us-hysteria2"));
});

test("gated plain subscription exposes products and independent CDN backups", () => {
  process.env.VPN_PANEL_PUBLISH_ALL_ENDPOINTS = "false";
  let plain: string;
  try {
    plain = plainSubscription(bundleAfterPolicy(), secure);
  } finally {
    delete process.env.VPN_PANEL_PUBLISH_ALL_ENDPOINTS;
  }
  const lines = plain.trim().split("\n");
  // The published list is health-ordered, so look each transport up by SNI.
  const lineFor = (sni: string) => lines.find((line) => line.includes(`sni=${sni}`)) ?? "";

  assert.equal(lines.length, 6);

  // Diagnostic transports remain assigned for admin testing but never leak to users.
  const smart = lineFor("smart-de.runet.example.com");
  assert.match(smart, /@192\.0\.2\.17:443/);
  assert.match(smart, /fp=firefox/);
  assert.match(smart, /fragment=/);
  assert.doesNotMatch(smart, /noises=/);

  const fullDe = lineFor("full-de.runet.example.com");
  assert.match(fullDe, /@192\.0\.2\.17:443/);
  assert.match(fullDe, /fp=firefox/);
  assert.ok(lineFor("smart-us.runet.example.com"));
  assert.ok(lineFor("full-us.runet.example.com"));
  assert.match(plain, /type=httpupgrade/);
  assert.match(plain, /type=ws/);
  assert.doesNotMatch(plain, /type=xhttp/);
});

test("measured scores rank routes without removing the only public Smart choice", () => {
  process.env.VPN_PANEL_PUBLISH_ALL_ENDPOINTS = "false";
  const candidates = [
    { ...endpoints[4], id: "smart-de-relay", label: "DE Smart", sort_order: 20 },
    { ...endpoints[7], id: "full-de-relay", label: "DE Full", sort_order: 21 },
    { ...endpoints[5], id: "us-reality", label: "US Backup", sort_order: 22 },
  ];
  const scores: VpnTestEndpointScore[] = [
    {
      endpointId: "smart-de-relay",
      score: 0,
      passed: 0,
      effectiveObservations: 116,
      endpointFailures: 116,
      runnerErrors: 122,
      telegramMedianMs: 11008,
      telegramP95Ms: 11022,
    },
    {
      endpointId: "full-de-relay",
      score: 96.6,
      passed: 114,
      effectiveObservations: 118,
      endpointFailures: 4,
      runnerErrors: 0,
      telegramMedianMs: 364,
      telegramP95Ms: 2875,
    },
  ];

  try {
    const ordered = orderPublicSubscriptionEndpoints(candidates, scores);

    assert.deepEqual(ordered.map((endpoint) => endpoint.id), ["full-de-relay", "us-reality", "smart-de-relay"]);
  } finally {
    delete process.env.VPN_PANEL_PUBLISH_ALL_ENDPOINTS;
  }
});

test("a healthy list stays curated; failed exits retain one reserve per VPS", () => {
  const extras = ["us-reality", "de-cdn2", "us-cdn", "us-cdn2", "fi-cdn", "fi-cdn2"];
  const wide: Endpoint[] = [
    ...endpoints,
    ...extras.map((id, index) => ({ ...endpoints[0], id, label: id, sort_order: 50 + index })),
    { ...endpoints[0], id: "de-direct", label: "DE direct", sort_order: 90 },
  ];
  const measured = (value: number): VpnTestEndpointScore[] =>
    wide.map((endpoint) => ({
      endpointId: endpoint.id,
      score: value,
      passed: value,
      effectiveObservations: 120,
      endpointFailures: 100 - value,
      runnerErrors: 0,
      telegramMedianMs: 300,
      telegramP95Ms: 400,
    }));

  // 12 of the 16 assigned transports are curated, so a healthy fleet keeps the
  // diagnostic ids out of the subscription.
  const healthy = orderPublicSubscriptionEndpoints(wide, measured(99));
  assert.equal(healthy.length, 12);
  assert.ok(!healthy.some((endpoint) => endpoint.id === "de-direct"));
  assert.ok(!healthy.some((endpoint) => endpoint.id === "ru-full-relay"));

  // Failure retains one reserve for each exit without publishing all transports.
  const thin = orderPublicSubscriptionEndpoints(wide, measured(1));
  // DE needs both its best direct reserve and a relay for AUTO.
  assert.equal(thin.length, 4);
  assert.ok(thin.some((endpoint) => endpoint.id.includes("-de-")));
  assert.ok(thin.some((endpoint) => endpoint.id.includes("-us-")));
  assert.ok(thin.some((endpoint) => endpoint.id.startsWith("fi-")));

  // Explicit pinning still wins over the automatic rule.
  process.env.VPN_PANEL_PUBLISH_ALL_ENDPOINTS = "false";
  try {
    assert.equal(orderPublicSubscriptionEndpoints(wide, measured(1)).length, 4);
  } finally {
    delete process.env.VPN_PANEL_PUBLISH_ALL_ENDPOINTS;
  }
});

test("publish-all subscription keeps a zero-score endpoint and only uses the score to order", () => {
  const candidates = [
    { ...endpoints[4], id: "smart-de-relay", label: "DE Smart", sort_order: 20 },
    { ...endpoints[7], id: "full-de-relay", label: "DE Full", sort_order: 21 },
    { ...endpoints[5], id: "us-reality", label: "US Backup", sort_order: 22 },
    { ...endpoints[6], id: "de-direct", label: "DE diagnostic", sort_order: 23 },
  ];
  const scores: VpnTestEndpointScore[] = [
    {
      endpointId: "smart-de-relay",
      score: 0,
      passed: 0,
      effectiveObservations: 116,
      endpointFailures: 116,
      runnerErrors: 122,
      telegramMedianMs: 11008,
      telegramP95Ms: 11022,
    },
    {
      endpointId: "full-de-relay",
      score: 96.6,
      passed: 114,
      effectiveObservations: 118,
      endpointFailures: 4,
      runnerErrors: 0,
      telegramMedianMs: 364,
      telegramP95Ms: 2875,
    },
  ];

  process.env.VPN_PANEL_PUBLISH_ALL_ENDPOINTS = "true";
  const ordered = orderPublicSubscriptionEndpoints(candidates, scores);
  delete process.env.VPN_PANEL_PUBLISH_ALL_ENDPOINTS;
  const ids = ordered.map((endpoint) => endpoint.id);

  // Explicit operator override only: recovery mode does not enable this.
  assert.equal(ordered.length, 4);
  assert.deepEqual(new Set(ids), new Set(["smart-de-relay", "full-de-relay", "us-reality", "de-direct"]));
  // A score only orders the list now: the healthy route leads, the zero-score
  // route stays available.
  assert.equal(ids[0], "full-de-relay");
  assert.ok(ids.includes("smart-de-relay"));
  assert.equal(plainSubscription({ ...bundle, endpoints: ordered }, secure).trim().split("\n").length, 4);
});

test("Reality VLESS links retain fragmentation without incompatible Happ noises", () => {
  const plain = plainSubscription(bundle, secure);
  const lines = plain.trim().split("\n");

  // Find all Reality links (ru-smart-relay and ru-full-relay)
  const realityLines = lines.filter((l) => l.includes("security=reality"));
  assert.ok(realityLines.length >= 2, "expected at least 2 Reality links");

  for (const line of realityLines) {
    assert.match(line, /fragment=1-10%2C5-20%2Ctlshello/, "Reality link must have fragment param");
    assert.doesNotMatch(line, /noises=/, "Happ 5.3 must not generate rand: rand in FinalMask");
  }
});

test("non-Reality endpoints do not have fragment/noises params", () => {
  const diagnosticEndpoint = endpoints.find((endpoint) => endpoint.id === "de-httpupgrade")!;
  const link = vlessLink(diagnosticEndpoint, bundle.xrayUuid, secure);
  assert.ok(link);
  assert.doesNotMatch(link, /fragment=/, "non-Reality link must not have fragment");
  assert.doesNotMatch(link, /noises=/, "non-Reality link must not have noises");
});

test("vlessLink removes legacy noises even from endpoint query overrides", () => {
  const realityEndpoint = endpoints.find((e) => e.kind === "vless-reality")!;
  const link = vlessLink({ ...realityEndpoint, config: { ...realityEndpoint.config, query: { noises: "rand,50-150,10-50,ip" } } }, bundle.xrayUuid, secure);
  assert.ok(link);
  assert.match(link, /fragment=/);
  assert.doesNotMatch(link, /noises=/);
  assert.match(link, /fp=firefox/);
});


test("Happ routing sends everything except Russia through the VPN", () => {
  const link = happRoutingLink();
  assert.match(link, /^happ:\/\/routing\/onadd\//);
  const payload = decodeHappRoutingLink(link);

  assert.equal(payload.Name, "Relay-managed routing");
  // Everything that is not Russian is proxied; only the direct exceptions stay.
  assert.equal(payload.GlobalProxy, "true");
  assert.equal(payload.FakeDNS, "false");
  assert.equal(payload.Geoipurl, "https://github.com/golukon/russia-only-geoip/releases/latest/download/geoip.dat");
  assert.equal(payload.Geositeurl, "https://github.com/golukon/russia-only-geosite/releases/latest/download/geosite.dat");

  // Russian traffic is strictly direct even if a proxy rule could ever match.
  assert.ok(payload.DirectSites.includes("vpn.example.com"));
  assert.ok(payload.DirectSites.includes("geosite:category-ru"));
  assert.ok(payload.DirectIp.includes("geoip:private"));
  assert.ok(payload.DirectIp.includes("geoip:ru"));

  const proxySites = payload.ProxySites as string[];
  for (const expected of [
    // OpenAI family (workos hosts the auth flow)
    "openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com", "workos.com",
    // Telegram family
    "telegram.org", "telegram.me", "t.me", "telesco.pe", "telegra.ph",
    // WhatsApp family
    "whatsapp.com", "whatsapp.net", "wa.me",
  ]) {
    assert.ok(proxySites.includes(expected), `${expected} must be proxied`);
  }
  assert.ok(proxySites.includes("openrouter.ai"));
  assert.ok(proxySites.includes("github.com"));
  // No Russian site may be proxied: "все русские строго direct".
  assert.ok(!proxySites.some((site) => site === "publication.pravo.gov.ru" || site.endsWith(".ru")));

  // Telegram apps connect to hardcoded DC IPs, so the official CIDR list must
  // be proxied; the compact russia-only geo DB has no telegram category, so
  // ProxyIp must carry plain CIDRs only.
  const proxyIp = payload.ProxyIp as string[];
  assert.ok(proxyIp.includes("149.154.160.0/20"));
  assert.ok(proxyIp.includes("91.108.4.0/22"));
  assert.ok(!proxyIp.some((entry) => entry.startsWith("geoip:")));

  assert.deepEqual(payload.BlockSites, []);
  assert.equal(payload.RemoteDNSDomain, "https://dns.google/dns-query");
});

test("Happ routing pulls the geo pair from the panel when it knows the public address", () => {
  const payload = decodeHappRoutingLink(happRoutingLink(undefined, "https://vpn.example.com/"));

  assert.equal(payload.Geoipurl, "https://vpn.example.com/geo/geoip.dat");
  assert.equal(payload.Geositeurl, "https://vpn.example.com/geo/geosite.dat");
  assert.equal(payload.GlobalProxy, "true");
});

test("v2ray subscription is base64 plain subscription", () => {
  assert.equal(Buffer.from(v2raySubscription(bundle, secure), "base64").toString("utf8"), plainSubscription(bundle, secure));
});

test("link slots include the Helsinki exit even before it is assigned", () => {
  const slots = linkSlots(bundle, secure);

  assert.deepEqual(slots.map((slot) => slot.id), ["smart-de-relay", "full-de-relay", "smart-us-relay", "full-us-relay", "fi-helsinki-relay"]);
  assert.equal(slots.filter((slot) => slot.available).length, 4);
  assert.equal(slots.at(-1)?.reason, "not assigned");
});

test("a data-declared regional product is emitted without adding it to source orders", () => {
  const dynamic = {
    ...bundle,
    endpoints: [...bundle.endpoints, {
      ...bundle.endpoints[0],
      id: "se-stockholm-relay",
      label: "Stockholm",
      config: { ...bundle.endpoints[0].config, public_catalog: true },
    }],
  };

  assert.match(plainSubscription(dynamic, secure), /Stockholm/);
  assert.ok(linkSlots(dynamic, secure).some((slot) => slot.id === "se-stockholm-relay" && slot.available));
});

test("sing-box subscription preserves Cloudflare fallback transports", () => {
  // The tiny fixture sits below the publish-all floor; pin the policy to prove
  // the curated transport set and its order.
  process.env.VPN_PANEL_PUBLISH_ALL_ENDPOINTS = "false";
  let generated: Record<string, unknown>;
  try {
    generated = singBoxSubscription(bundleAfterPolicy(), secure, { mode: 'all' });
  } finally {
    delete process.env.VPN_PANEL_PUBLISH_ALL_ENDPOINTS;
  }
  const outbounds = generated.outbounds as Array<Record<string, unknown>>;

  assert.equal((generated.route as Record<string, unknown>).final, "proxy");
  assert.equal(outbounds[0].type, "selector");
  // Without measurements the policy falls back to the stable sort_order, so the
  // httpupgrade transport leads and the Cloudflare backup stays present.
  assert.deepEqual(outbounds[0].outbounds, ["auto", "de-httpupgrade", "smart-de-relay", "full-de-relay", "smart-us-relay", "full-us-relay", "de-cdn"]);
});

test("sing-box subscription answers with IPv4 only", () => {
  const generated = singBoxSubscription(bundle, secure, { mode: 'all' });
  const dns = generated.dns as Record<string, unknown>;
  const rules = dns.rules as Array<Record<string, unknown>>;
  const fallback = rules.find((rule) => rule.server === "remote" && !rule.ip_is_private);

  // A client on a network without native IPv6 cannot dial an AAAA record, so
  // the answer must not contain one.
  assert.equal(fallback?.strategy, "ipv4_only");
});

test("macOS sing-box profile proxies SmartDNS families and sends everything else direct", () => {
  const generated = macosSingBoxSubscription(bundle, secure, macPolicy);
  const inbound = (generated.inbounds as Array<Record<string, unknown>>)[0];
  const route = generated.route as Record<string, unknown>;
  const rules = route.rules as Array<Record<string, unknown>>;
  const proxyRule = rules.find((rule) => rule.outbound === "proxy");
  const proxyExactRule = rules.find((rule) => rule.outbound === "proxy" && Array.isArray(rule.domain));
  const proxy = (generated.outbounds as Array<Record<string, unknown>>).find((outbound) => outbound.tag === "proxy");

  assert.deepEqual(inbound, { type: "mixed", tag: "mixed-in", listen: "127.0.0.1", listen_port: 2080 });
  assert.equal(route.final, "direct");
  assert.equal(route.default_domain_resolver, "local");
  assert.equal(route.rule_set, undefined);
  assert.deepEqual(proxyRule?.domain_suffix, ["antigravity.google", "chatgpt.com", "claude.ai", "telegram.org"]);
  assert.deepEqual(proxyExactRule?.domain, ["api.openai.com", "api.telegram.org"]);
  assert.equal(proxy?.default, "de-httpupgrade");
  assert.equal((generated.dns as Record<string, unknown>).final, "remote");
  assert.deepEqual((generated.dns as Record<string, unknown>).rules, []);
  assert.deepEqual((generated.dns as Record<string, unknown>).servers, [
    { type: "local", tag: "local" },
    { type: "https", tag: "remote", server: "1.1.1.1", path: "/dns-query" },
  ]);
});

test("xray json keeps Russian traffic direct and tunnels everything else", () => {
  const directory = mkdtempSync(join(tmpdir(), "ru-geo-test."));
  writeFileSync(join(directory, "ru-domains.json"), JSON.stringify({ domains: ["domain:yandex.ru", "full:vk.com"] }));
  const previous = process.env.VPN_PANEL_XRAY_GEO_RU_DIR;
  process.env.VPN_PANEL_XRAY_GEO_RU_DIR = directory;
  try {
    const generated = xrayClientSubscription(bundle, secure);
    const routing = generated.routing as Record<string, unknown>;
    const rules = routing.rules as Array<Record<string, unknown>>;

    assert.equal(routing.domainStrategy, "IPIfNonMatch");
    assert.deepEqual(rules[0].ip, ["geoip:private"]);

    // The Russian domains are embedded instead of selected by a geosite code:
    // a client whose own geo database lacks the category would refuse to start.
    const ruDomains = rules.find((rule) => Array.isArray(rule.domain) && rule.domain.includes("domain:yandex.ru"));
    assert.ok(ruDomains, "the Russian domain list must be inlined");
    assert.equal(ruDomains.outboundTag, "direct");
    assert.ok(!rules.some((rule) => Array.isArray(rule.domain) && rule.domain.includes("geosite:category-ru")));

    const ruAddresses = rules.find((rule) => Array.isArray(rule.ip) && rule.ip.includes("geoip:ru"));
    assert.ok(ruAddresses, "Russian addresses must stay direct");
    assert.equal(ruAddresses.outboundTag, "direct");

    const catchAll = rules[rules.length - 1];
    assert.equal(catchAll.network, "tcp,udp");
    assert.equal(catchAll.balancerTag, "bez-all");
  } finally {
    if (previous === undefined) delete process.env.VPN_PANEL_XRAY_GEO_RU_DIR;
    else process.env.VPN_PANEL_XRAY_GEO_RU_DIR = previous;
  }
});

test("xray json preserves CDN and HTTPUpgrade backup transports", () => {
  const generated = xrayClientSubscription(bundle, secure);
  const outbounds = generated.outbounds as Array<Record<string, unknown>>;
  const tags = outbounds.map((outbound) => outbound.tag);
  assert.deepEqual(tags.slice(0, 4), ["smart-de-relay", "full-de-relay", "smart-us-relay", "full-us-relay"]);
  assert.ok(tags.includes("de-cdn"));
  assert.ok(tags.includes("de-httpupgrade"));
});

test("macOS smart Xray config uses user-level proxies and sends SmartDNS proxy families through least-ping", () => {
  const generated = macosXraySubscription(bundle, secure, smartDnsPolicy, "smart");
  const routing = generated.routing as Record<string, unknown>;
  const rules = routing.rules as Array<Record<string, unknown>>;
  const balancers = routing.balancers as Array<Record<string, unknown>>;

  assert.deepEqual((generated.inbounds as Array<Record<string, unknown>>).map((inbound) => inbound.protocol), ["socks", "http"]);
  assert.equal((generated.inbounds as Array<Record<string, unknown>>).some((inbound) => inbound.protocol === "tun"), false);
  assert.ok((generated.outbounds as Array<Record<string, unknown>>)
    .filter((outbound) => outbound.protocol === "vless")
    .every((outbound) => isIP(String(((outbound.settings as Record<string, unknown>).vnext as Array<Record<string, unknown>>)[0].address)) === 4));

  assert.equal(balancers[0].tag, "bez-de");
  assert.deepEqual(balancers[0].strategy, { type: "leastPing" });
  assert.equal(balancers[0].fallbackTag, "de-httpupgrade");
  assert.ok(rules.some((rule) => rule.balancerTag === "bez-de" && (rule.domain as string[]).includes("domain:openai.com")));
  assert.ok(rules.some((rule) => rule.balancerTag === "bez-de" && (rule.domain as string[]).includes("domain:telegram.org")));
  assert.ok(rules.some((rule) => rule.balancerTag === "bez-de" && (rule.domain as string[]).includes("domain:cline.bot")));
  assert.ok(rules.some((rule) => rule.balancerTag === "bez-de" && (rule.domain as string[]).includes("domain:api.cline.bot")));
  assert.ok(!rules.some((rule) => rule.outboundTag === "direct" && Array.isArray(rule.domain) && rule.domain.includes("domain:ru")));
  assert.ok(rules.some((rule) => rule.outboundTag === "direct" && Array.isArray(rule.ip) && rule.ip.includes("192.168.0.0/16")));
  assert.ok(rules.some((rule) => rule.balancerTag === "bez-ai-us" && (rule.domain as string[]).includes("domain:antigravity.google")));
  assert.deepEqual(rules.at(-1), {type: "field", network: "tcp,udp", outboundTag: "direct"});
});

test("macOS all and ru AUTO use declared relays and public HY2 without broadening DE policy", () => {
  const nl: Endpoint = { ...endpoints[0], id: "nl-entry", config: { ...endpoints[0].config, relay_entry: true, public_catalog: true } };
  const hy: Endpoint = { ...endpoints[0], id: "us-hysteria2", kind: "hysteria2", config: { public_catalog: true, sni: "example.org" } };
  for (const mode of ["all", "ru"] as const) {
    const profile = macosXraySubscription({ ...bundle, endpoints: [endpoints[0], nl, hy] }, secure, smartDnsPolicy, mode);
    const routing = profile.routing as { balancers: Array<{ tag: string; selector: string[] }>; rules: Array<Record<string, any>> };
    const all = routing.balancers.find(b => b.tag === "bez-all")!;
    assert.deepEqual(new Set(all.selector), new Set([endpoints[0].id, nl.id, hy.id]));
    assert.ok((profile.observatory as { subjectSelector: string[] }).subjectSelector.includes(nl.id));
    if (mode === "ru") assert.ok(routing.rules.some(r => r.outboundTag === "direct" && r.ip?.includes("geoip:ru")));
  }
  const auto = happJsonSubscription({ ...bundle, endpoints: [endpoints[0], nl, hy] }, secure, smartDnsPolicy)[0];
  const de = (auto.routing as { balancers: Array<{ tag: string; selector: string[] }> }).balancers.find(b => b.tag === "bez-de")!;
  assert.ok(!de.selector.includes(nl.id) && !de.selector.includes(hy.id));
});

test("macOS all Xray config routes external traffic through the least-ping balancer without TUN", () => {
  const generated = macosXraySubscription(bundle, secure, smartDnsPolicy, "all");
  const routing = generated.routing as Record<string, unknown>;
  const rules = routing.rules as Array<Record<string, unknown>>;
  const allBalancer = (routing.balancers as Array<Record<string, unknown>>).find((balancer) => balancer.tag === "bez-all");

  assert.ok(allBalancer);
  assert.equal((generated.inbounds as Array<Record<string, unknown>>).some((inbound) => inbound.protocol === "tun"), false);
  assert.ok((generated.outbounds as Array<Record<string, unknown>>)
    .filter((outbound) => outbound.protocol === "vless")
    .every((outbound) => isIP(String(((outbound.settings as Record<string, unknown>).vnext as Array<Record<string, unknown>>)[0].address)) === 4));
  assert.deepEqual(allBalancer.strategy, { type: "leastPing" });
  assert.equal(allBalancer.fallbackTag, "smart-de-relay");
  assert.ok(rules.some((rule) => rule.balancerTag === "bez-all" && rule.network === "tcp,udp"));
  assert.ok(rules.some((rule) => rule.outboundTag === "direct" && Array.isArray(rule.ip) && rule.ip.includes("192.168.0.0/16")));
  assert.equal(rules.some((rule) => rule.outboundTag === "direct" && Array.isArray(rule.domain) && rule.domain.includes("domain:ru")), false);
  assert.equal(rules.some((rule) => rule.balancerTag === "bez-de" || rule.balancerTag === "bez-us"), false);
  assert.equal(rules.at(-1)?.balancerTag, "bez-all");
});

test("happDeeplink produces valid happ://subscription-url/add/ URL", () => {
  const subUrl = "https://vpn.example.com/sub/abc123/plain";
  const link = happDeeplink(subUrl);
  assert.ok(link.startsWith("happ://subscription-url/add/"));
  const decoded = Buffer.from(link.replace("happ://subscription-url/add/", ""), "base64url").toString("utf8");
  assert.equal(decoded, "https://vpn.example.com/sub/abc123/happ-json");
});

test("announceHeader returns base64: prefixed string", () => {
  const msg = "Test announce";
  const hdr = announceHeader(msg);
  assert.ok(hdr.startsWith("base64:"));
  const decoded = Buffer.from(hdr.replace("base64:", ""), "base64").toString("utf8");
  assert.equal(decoded, msg);
});


test("V2Box managed onboarding uses the central JSON subscription with no duplicate paths", () => {
  const source = "https://vpn.example.com/sub/example-token/plain";
  const managed = "https://vpn.example.com/sub/example-token/happ-json";
  assert.equal(v2boxManagedSubscriptionUrl(source), managed);
  assert.equal(v2boxManagedSubscriptionUrl(managed), managed);
  const deeplink = new URL(v2boxDeeplink(source));
  assert.equal(deeplink.protocol, "v2box:");
  assert.equal(deeplink.hostname, "install-sub");
  assert.equal(deeplink.searchParams.get("url"), managed);
  assert.equal(deeplink.searchParams.get("name"), "BezVPN");
});
