import test from "node:test";
import assert from "node:assert/strict";
import { parse } from "yaml";
import { clashSubscription } from "../src/clash-subscription.js";
import type { ClientBundle } from "../src/subscriptions.js";
import type { SecureConfig } from "../src/secure-config.js";
import type { Endpoint } from "../src/types.js";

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

const UUID = "11111111-1111-4111-8111-111111111111";
const BASE_URL = "https://vpn.example.com";

const reality: Endpoint = {
  id: "smart-de-relay",
  label: "Smart DE",
  kind: "vless-reality",
  address: "192.0.2.17",
  port: 443,
  profile_id: "smart-de-relay",
  enabled: true,
  sort_order: 0,
  config: {
    sni: "smart-de.runet.example.com",
    flow: "xtls-rprx-vision",
    short_id: "263ef95a",
    public_key: "PUBLIC-KEY",
    fingerprint: "chrome",
  },
};

const ws: Endpoint = {
  id: "de-cdn",
  label: "DE-CDN fallback",
  kind: "vless-ws",
  address: "cdn.example.net",
  port: 443,
  profile_id: "de-cdn",
  enabled: true,
  sort_order: 1,
  config: {
    public_catalog: true,
    query: {
      fp: "ios",
      sni: "vpn2.example.com",
      alpn: "http/1.1",
      host: "cdn.example.net",
      path: "/cdn-ws",
      type: "ws",
      security: "tls",
    },
  },
};

const grpc: Endpoint = {
  id: "de-grpc",
  label: "DE-gRPC fallback",
  kind: "vless-grpc",
  address: "vpn2.example.com",
  port: 443,
  profile_id: "de-grpc",
  enabled: true,
  sort_order: 2,
  config: {
    public_catalog: true,
    query: {
      fp: "chrome",
      sni: "vpn2.example.com",
      type: "grpc",
      security: "tls",
      encryption: "none",
      serviceName: "/grpc",
    },
  },
};

const httpupgrade: Endpoint = {
  id: "de-httpupgrade",
  label: "DE-HTTPUpgrade fallback",
  kind: "vless-httpupgrade",
  address: "vpn2.example.com",
  port: 443,
  profile_id: "de-httpupgrade",
  enabled: true,
  sort_order: 3,
  config: {
    query: {
      fp: "chrome",
      sni: "vpn2.example.com",
      path: "/hup",
      type: "httpupgrade",
      security: "tls",
      encryption: "none",
    },
  },
};

const hysteria: Endpoint = {
  id: "de-hysteria2",
  label: "Germany VPN · Hysteria2",
  kind: "hysteria2",
  address: "192.0.2.15",
  port: 24443,
  profile_id: "de-hysteria2",
  enabled: true,
  sort_order: 4,
  config: {
    public_catalog: true,
    sni: "vpn2.example.com",
    query: { sni: "vpn2.example.com" },
  },
};

const xhttp: Endpoint = {
  id: "de-xhttp-h2",
  label: "DE-XHTTP-H2",
  kind: "vless-xhttp",
  address: "vpn2.example.com",
  port: 28443,
  profile_id: "de-xhttp-h2",
  enabled: true,
  sort_order: 5,
  config: {
    public_catalog: true,
    query: {
      fp: "chrome",
      sni: "vpn2.example.com",
      path: "/xhttp-h2",
      type: "xhttp",
      security: "tls",
    },
  },
};

const disabled: Endpoint = { ...reality, id: "us-reality", label: "US Reality 443", enabled: false };

function bundleOf(endpoints: Endpoint[]): ClientBundle {
  return {
    accountId: "a",
    clientId: "c",
    login: "test",
    displayName: "Test",
    token: "fixture",
    xrayUuid: UUID,
    endpoints,
  };
}

const bundle = bundleOf([reality, ws, grpc, httpupgrade, hysteria, xhttp, disabled]);

type ClashDoc = {
  proxies: Array<Record<string, unknown>>;
  "proxy-groups": Array<Record<string, unknown>>;
  rules: string[];
  [key: string]: unknown;
};

function documentOf(source: ClientBundle, mode: "all" | "ru" = "ru"): ClashDoc {
  const raw = clashSubscription(source, secure, { mode, publicBaseUrl: BASE_URL });
  // The document has to be readable by a real parser, not only by the
  // emitter that wrote it.
  return parse(raw) as ClashDoc;
}

test("the Clash document parses as YAML and carries the three sections", () => {
  const doc = documentOf(bundle);
  assert.ok(Array.isArray(doc.proxies));
  assert.ok(Array.isArray(doc["proxy-groups"]));
  assert.ok(Array.isArray(doc.rules));
});

test("the document disables IPv6 so a client without native IPv6 stays on IPv4", () => {
  const doc = documentOf(bundle);
  assert.equal(doc.ipv6, false);
});

test("every proxy carries a name and a type", () => {
  const doc = documentOf(bundle);
  assert.ok(doc.proxies.length > 0);
  for (const proxy of doc.proxies) {
    assert.equal(typeof proxy.name, "string");
    assert.ok((proxy.name as string).length > 0);
    assert.equal(typeof proxy.type, "string");
    assert.ok((proxy.type as string).length > 0);
  }
});

test("the groups only refer to proxies and groups that exist", () => {
  const doc = documentOf(bundle);
  const proxyNames = new Set(doc.proxies.map((proxy) => proxy.name as string));
  const groupNames = new Set(doc["proxy-groups"].map((group) => group.name as string));
  for (const group of doc["proxy-groups"]) {
    assert.ok(groupNames.has(group.name as string));
    const members = group.proxies as string[];
    assert.ok(members.length > 0);
    for (const member of members) {
      // A member is either a proxy of this document or another group.
      assert.ok(
        proxyNames.has(member) || groupNames.has(member),
        `group ${String(group.name)} refers to the unknown member ${member}`,
      );
    }
  }
});

test("there is a select group over every proxy and a group that measures the latency", () => {
  const doc = documentOf(bundle);
  const proxyNames = doc.proxies.map((proxy) => proxy.name as string);
  const select = doc["proxy-groups"].find((group) => group.type === "select");
  assert.ok(select, "the document needs a select group");
  for (const name of proxyNames) {
    assert.ok((select!.proxies as string[]).includes(name), `the select group misses ${name}`);
  }
  const urlTest = doc["proxy-groups"].find((group) => group.type === "url-test");
  assert.ok(urlTest, "the document needs a url-test group");
  assert.ok(typeof urlTest!.url === "string" && (urlTest!.url as string).length > 0);
  assert.equal(typeof urlTest!.interval, "number");
});

test("the Russian rules come before the final MATCH rule", () => {
  const doc = documentOf(bundle);
  const rules = doc.rules;
  const ruIndex = rules.indexOf("GEOIP,RU,DIRECT");
  const geositeIndex = rules.indexOf("GEOSITE,category-ru,DIRECT");
  const matchIndex = rules.findIndex((rule) => rule.startsWith("MATCH,"));
  assert.ok(ruIndex >= 0, "the Russian address rule is missing");
  assert.ok(geositeIndex >= 0, "the Russian domain rule is missing");
  assert.ok(matchIndex >= 0, "the document needs a final MATCH rule");
  assert.ok(ruIndex < matchIndex);
  assert.ok(geositeIndex < matchIndex);
});

test("the private ranges stay direct and the last rule is a MATCH", () => {
  const doc = documentOf(bundle);
  const rules = doc.rules;
  const last = rules[rules.length - 1];
  assert.ok(last.startsWith("MATCH,"), `the last rule is ${last}`);
  const select = doc["proxy-groups"].find((group) => group.type === "select");
  assert.ok(select);
  assert.equal(last, `MATCH,${String(select!.name)}`);
  assert.ok(rules.includes("IP-CIDR,127.0.0.0/8,DIRECT,no-resolve"));
  // The private ranges are written as plain CIDR rules. A GEOIP rule for the
  // private category would make the whole profile depend on a geo file that
  // the client has to download first.
  assert.ok(!rules.some((rule) => rule.startsWith("GEOIP,private")));
  const privateIndex = rules.indexOf("IP-CIDR,127.0.0.0/8,DIRECT,no-resolve");
  assert.ok(privateIndex < rules.length - 1);
});

test("the Reality proxy carries the key, the short id, the server name, the flow and the fingerprint", () => {
  const doc = documentOf(bundle);
  const proxy = doc.proxies.find((item) => item.type === "vless" && item.reality_opts !== undefined
    || item.type === "vless" && item["reality-opts"] !== undefined);
  assert.ok(proxy, "the Reality proxy is missing");
  const realityOpts = (proxy!["reality-opts"] ?? {}) as Record<string, unknown>;
  assert.equal(realityOpts["public-key"], "PUBLIC-KEY");
  assert.equal(realityOpts["short-id"], "263ef95a");
  assert.equal(proxy!.servername, "smart-de.runet.example.com");
  assert.equal(proxy!.flow, "xtls-rprx-vision");
  assert.equal(proxy!["client-fingerprint"], "chrome");
  assert.equal(proxy!.server, "192.0.2.17");
  assert.equal(proxy!.port, 443);
  assert.equal(proxy!.tls, true);
  assert.equal(proxy!.network, "tcp");
});

test("the Hysteria2 proxy carries the client credential and the server name", () => {
  const doc = documentOf(bundle);
  const proxy = doc.proxies.find((item) => item.type === "hysteria2");
  assert.ok(proxy, "the Hysteria2 proxy is missing");
  assert.equal(proxy!.server, "192.0.2.15");
  assert.equal(proxy!.port, 24443);
  assert.equal(proxy!.password, UUID);
  assert.equal(proxy!.sni, "vpn2.example.com");
  assert.deepEqual(proxy!.alpn, ["h3"]);
});

test("the WebSocket proxy carries the path, the Host header and the HTTP/1.1 ALPN", () => {
  const doc = documentOf(bundle);
  const proxy = doc.proxies.find((item) => item.network === "ws");
  assert.ok(proxy, "the WebSocket proxy is missing");
  assert.equal(proxy!.servername, "vpn2.example.com");
  assert.deepEqual(proxy!.alpn, ["http/1.1"]);
  const options = (proxy!["ws-opts"] ?? {}) as Record<string, unknown>;
  assert.equal(options.path, "/cdn-ws");
  assert.deepEqual(options.headers, { Host: "cdn.example.net" });
});

test("the gRPC and the HTTPUpgrade proxies carry their transport options", () => {
  const doc = documentOf(bundle);
  const grpcProxy = doc.proxies.find((item) => item.network === "grpc");
  assert.ok(grpcProxy);
  assert.deepEqual(grpcProxy!["grpc-opts"], { "grpc-service-name": "/grpc" });
  const upgradeProxy = doc.proxies.find((item) => item.network === "httpupgrade");
  assert.ok(upgradeProxy);
  assert.deepEqual(upgradeProxy!["http-upgrade-opts"], { path: "/hup" });
});

test("an endpoint Clash.Meta cannot represent is skipped and named in the header", () => {
  const raw = clashSubscription(bundle, secure, { publicBaseUrl: BASE_URL });
  const doc = parse(raw) as ClashDoc;
  const names = doc.proxies.map((proxy) => proxy.name as string);
  assert.ok(!names.includes("DE-XHTTP-H2"), "the XHTTP endpoint must not reach the client");
  assert.match(raw, /# Пропущено: de-xhttp-h2/);
  assert.match(raw, /XHTTP/);
});

test("a disabled endpoint stays out of the document", () => {
  const doc = documentOf(bundle);
  const names = doc.proxies.map((proxy) => proxy.name as string);
  assert.ok(!names.includes("US Reality 443"));
});

test("a name with special characters survives the round trip", () => {
  const odd: Endpoint = {
    ...reality,
    id: "fi-helsinki-relay",
    label: 'Helsinki: "quoted" #1 — 443',
  };
  const doc = documentOf(bundleOf([odd]));
  // The label carries a colon, a quote, a hash and a dash, so the emitter
  // has to quote it and the parser has to give it back unchanged. The
  // region flag of the endpoint id is part of the name as well.
  assert.equal(doc.proxies[0].name, '🇫🇮 Helsinki: "quoted" #1 — 443');
});

test("the document carries no tab character", () => {
  const raw = clashSubscription(bundle, secure, { publicBaseUrl: BASE_URL });
  assert.ok(!raw.includes("\t"), "a tab breaks the YAML indentation");
});

test("the RU mode points the client at the geo pair of the panel", () => {
  const doc = documentOf(bundle);
  const geox = doc["geox-url"] as Record<string, unknown>;
  assert.equal(geox.geoip, `${BASE_URL}/geo/geoip.dat`);
  assert.equal(geox.geosite, `${BASE_URL}/geo/geosite.dat`);
  assert.equal(doc["geo-auto-update"], false);
});

test("the RU mode loads the geo pair of the panel instead of an MMDB database", () => {
  const doc = documentOf(bundle);
  // With geodata-mode false, mihomo resolves a GEOIP rule against an MMDB
  // database and ignores geox-url.geoip: the client pulls a foreign MMDB from
  // GitHub at startup and refuses the whole profile when GitHub is out of
  // reach. Only the .dat pair of the panel keeps GEOIP,RU working.
  assert.equal(doc["geodata-mode"], true);
});

test("the all mode drops the Russian rules and needs no geo pair", () => {
  const doc = documentOf(bundle, "all");
  assert.ok(!doc.rules.includes("GEOIP,RU,DIRECT"));
  assert.ok(!doc.rules.includes("GEOSITE,category-ru,DIRECT"));
  assert.ok(doc["geox-url"] === undefined);
  assert.ok(doc.rules[doc.rules.length - 1].startsWith("MATCH,"));
});

test("the header names the product and the mode", () => {
  const raw = clashSubscription(bundle, secure, { publicBaseUrl: BASE_URL });
  assert.match(raw, /^# BezVPN/);
  assert.match(raw, /Режим: ru/);
});

test("an empty endpoint list produces an error instead of a broken document", () => {
  assert.throws(
    () => clashSubscription(bundleOf([]), secure, { publicBaseUrl: BASE_URL }),
    /no Clash.Meta compatible endpoints/,
  );
});

test("a bundle of endpoints Clash.Meta cannot represent produces an error too", () => {
  assert.throws(
    () => clashSubscription(bundleOf([xhttp]), secure, { publicBaseUrl: BASE_URL }),
    /no Clash.Meta compatible endpoints/,
  );
});

test("the RU mode refuses to render without the public address of the panel", () => {
  assert.throws(
    () => clashSubscription(bundle, secure, { mode: "ru" }),
    /public base URL/,
  );
});

test("the rules cover the private ranges without a geo database", () => {
  const doc = documentOf(bundle, "all");
  // A GEOIP rule for the private category would make the whole profile
  // depend on a geo file that the client has to download, and the inline
  // CIDR rules already cover the same ranges.
  assert.ok(!doc.rules.some((rule) => rule.startsWith("GEOIP,private")));
  for (const cidr of ["0.0.0.0/8", "10.0.0.0/8", "127.0.0.0/8", "192.168.0.0/16", "224.0.0.0/4", "240.0.0.0/4", "ff00::/8"]) {
    assert.ok(doc.rules.includes(`IP-CIDR,${cidr},DIRECT,no-resolve`), `missing ${cidr}`);
  }
});

test("two endpoints cannot end up with the same proxy name", () => {
  // The label of the second endpoint is the name the third one falls back
  // to, so a deduplication that checks the base name only collides.
  const first: Endpoint = { ...httpupgrade, label: "Z" };
  const second: Endpoint = { ...ws, id: "de-cdn2", label: "Z [de-cdn]" };
  const third: Endpoint = { ...ws, label: "Z" };
  const doc = documentOf(bundleOf([first, second, third]));
  const names = doc.proxies.map((proxy) => String(proxy.name));

  // mihomo refuses a configuration with a duplicate proxy name, and then
  // the client loads nothing at all.
  assert.equal(new Set(names).size, names.length, `duplicate proxy names: ${names.join(", ")}`);
});

test("a newline in the endpoint id cannot inject a key into the document", () => {
  const hostile: Endpoint = {
    ...ws,
    config: {
      public_catalog: true,
      query: { fp: "chrome", sni: "vpn2.example.com", type: "smoke\ninject: yes", security: "tls" },
    },
  };
  const raw = clashSubscription(bundleOf([reality, hostile]), secure, { mode: "ru", publicBaseUrl: BASE_URL });
  const doc = parse(raw) as Record<string, unknown>;

  // The reason of a skipped endpoint reaches the header of the document. A
  // newline there would end the comment and turn the rest of the value into
  // content of the document.
  assert.equal(doc["inject"], undefined);
});
