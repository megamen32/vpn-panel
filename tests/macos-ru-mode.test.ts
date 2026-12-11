import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import fastify from "fastify";
import { useInfrastructureFixture } from "./infrastructure-fixture.js";
const controlCidrs = ["192.0.2.230/32", "198.51.100.230/32"];
useInfrastructureFixture((config) => { config.routing.controlDirectCidrs = controlCidrs; });
const { registerMacosRoutes } = await import("../src/macos-api.js");
import { MACOS_CONFIG_TOKEN } from "../src/macos-token.js";
import type { SecureConfig } from "../src/secure-config.js";
import type { ClientBundle } from "../src/subscriptions.js";
const { macosXraySubscription } = await import("../src/subscriptions.js");
import type { SmartDnsPolicy } from "../src/smart-dns-policy.js";
import type { Endpoint } from "../src/types.js";

const secure: SecureConfig = {
  defaults: { fingerprint: "firefox", flow: "xtls-rprx-vision", sni: "ya.ru", domain_strategy: "IPIfNonMatch" },
  nodes: [],
  server_configs: {},
};

const endpoints: Endpoint[] = [
  {
    id: "de-httpupgrade",
    label: "DE HTTPUpgrade",
    kind: "vless-httpupgrade",
    address: "192.0.2.15",
    port: 443,
    profile_id: "de-httpupgrade",
    enabled: true,
    sort_order: 0,
    config: { query: { type: "httpupgrade", host: "vpn2.example.com", sni: "vpn2.example.com" } },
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

const policy: SmartDnsPolicy = {
  defaultRoute: "proxy",
  localDefaultRoute: "direct",
  directSuffixes: ["ru"],
  directDomains: ["vpn.example.com"],
  proxySuffixes: ["chatgpt.com"],
  proxyDomains: ["api.openai.com"],
  localProxySuffixes: ["telegram.org"],
  localProxyDomains: ["api.telegram.org"],
  vusaProxySuffixes: [],
  vusaProxyDomains: [],
};

test("macOS Except RU profile keeps Russian traffic direct and tunnels everything else", () => {
  const generated = macosXraySubscription(bundle, secure, policy, "ru");
  const routing = generated.routing as Record<string, unknown>;
  const rules = routing.rules as Array<Record<string, unknown>>;
  const balancers = routing.balancers as Array<Record<string, unknown>>;

  const ruDomains = rules.find((rule) => Array.isArray(rule.domain) && rule.domain.includes("geosite:category-ru"));
  assert.ok(ruDomains, "Russian domains must be selected from the RU geosite");
  assert.equal(ruDomains.outboundTag, "direct");

  const ruAddresses = rules.find((rule) => Array.isArray(rule.ip) && rule.ip.includes("geoip:ru"));
  assert.ok(ruAddresses, "Russian addresses must be selected from the RU geoip");
  assert.equal(ruAddresses.outboundTag, "direct");

  const localAddresses = rules.find((rule) => Array.isArray(rule.ip) && rule.ip.includes("10.0.0.0/8"));
  assert.ok(localAddresses, "private addresses must stay on the machine");
  assert.equal(localAddresses.outboundTag, "direct");

  const catchAll = rules[rules.length - 1];
  assert.equal(catchAll.network, "tcp,udp");
  assert.equal(catchAll.balancerTag, "bez-all");
  assert.equal(catchAll.outboundTag, undefined);
  assert.ok(
    !rules.some((rule) => rule.network === "tcp,udp" && rule.outboundTag === "direct"),
    "the profile must never fall back to direct for unmatched traffic",
  );

  const balancer = balancers.find((item) => item.tag === "bez-all");
  assert.ok(balancer, "the catch-all must point at a balancer");
  assert.equal((balancer.strategy as Record<string, unknown>).type, "leastPing");
});

test("macOS Except RU profile is independent from the Smart domain policy", () => {
  const generated = macosXraySubscription(bundle, secure, policy, "ru");
  const rules = (generated.routing as Record<string, unknown>).rules as Array<Record<string, unknown>>;

  assert.ok(
    !rules.some((rule) => rule.balancerTag === "bez-de" || rule.balancerTag === "bez-us"),
    "the Except RU profile routes by geography, not by the Smart family list",
  );
  assert.ok(rules.some((rule) => rule.balancerTag === "bez-ai-us" && Array.isArray(rule.domain) && rule.domain.includes("domain:chatgpt.com")));

  const smart = macosXraySubscription(bundle, secure, policy, "smart");
  const smartRules = (smart.routing as Record<string, unknown>).rules as Array<Record<string, unknown>>;
  assert.equal(smartRules[smartRules.length - 1].balancerTag, "bez-de");
  assert.ok(smartRules.some((rule) => rule.balancerTag === "bez-de"));
});

test("macOS API serves the Except RU config and rejects unknown modes", async () => {
  const pool = {
    async query(sql: string) {
      if (sql.includes("from accounts where")) {
        return { rows: [{ id: "7", login: "bootstrap", display_name: "Masha", password_hash: "not-used", role: "user", enabled: true }] };
      }
      if (sql.includes("from accounts a")) {
        return { rows: [{ account_id: "7", client_id: "9", display_name: "Masha", login: "bootstrap", xray_uuid: "a5c1b3e1-6fc9-4573-ada5-5022d4fc4b6b", token: "subscription-secret" }] };
      }
      return { rows: endpoints };
    },
  } as never;
  const app = fastify();
  registerMacosRoutes(app, { baseUrl: "https://vpn.example.com", pool, secure, loadPolicy: async () => policy });

  const auth = `Bearer ${MACOS_CONFIG_TOKEN}`;
  const ru = await app.inject({ method: "GET", url: "/api/user/client-xray-config?mode=ru", headers: { authorization: auth } });
  assert.equal(ru.statusCode, 200);
  const rules = JSON.parse(ru.body).routing.rules as Array<Record<string, unknown>>;
  assert.ok(rules.some((rule) => Array.isArray(rule.domain) && rule.domain.includes("geosite:category-ru")));
  assert.equal(JSON.parse(ru.body).routing.rules.at(-1).balancerTag, "bez-all");
  assert.doesNotMatch(ru.body, new RegExp(MACOS_CONFIG_TOKEN));

  const unknown = await app.inject({ method: "GET", url: "/api/user/client-xray-config?mode=other", headers: { authorization: auth } });
  assert.equal(unknown.statusCode, 400);

  await app.close();
});

test("macOS API serves the RU-only geo pair to the authorized client only", async () => {
  const directory = await mkdtemp(join(tmpdir(), "ru-geo-api."));
  await writeFile(join(directory, "geoip.dat"), "geoip-payload");
  await writeFile(join(directory, "geosite.dat"), "geosite-payload");

  const pool = { async query() { return { rows: [] }; } } as never;
  const app = fastify();
  registerMacosRoutes(app, { baseUrl: "https://vpn.example.com", pool, secure, loadPolicy: async () => policy, geoDir: directory });

  const unauthorized = await app.inject({ method: "GET", url: "/api/user/client-geo/geoip.dat" });
  assert.equal(unauthorized.statusCode, 401);

  const auth = `Bearer ${MACOS_CONFIG_TOKEN}`;
  const geoip = await app.inject({ method: "GET", url: "/api/user/client-geo/geoip.dat", headers: { authorization: auth } });
  assert.equal(geoip.statusCode, 200);
  assert.equal(geoip.body, "geoip-payload");

  const geosite = await app.inject({ method: "GET", url: "/api/user/client-geo/geosite.dat", headers: { authorization: auth } });
  assert.equal(geosite.statusCode, 200);
  assert.equal(geosite.body, "geosite-payload");

  const unknown = await app.inject({ method: "GET", url: "/api/user/client-geo/passwd", headers: { authorization: auth } });
  assert.equal(unknown.statusCode, 404);

  await app.close();
});

test("every Bez mode applies the control address bypass before other routes", () => {
  for (const mode of ["smart", "all", "ru"] as const) {
    const config = macosXraySubscription(bundle, secure, policy, mode);
    const routing = config.routing as { rules: Array<Record<string, unknown>> };
    assert.deepEqual(routing.rules[0], {
      type: "field", ruleTag: "bez-control-direct", ip: controlCidrs, outboundTag: "direct",
    });
  }
});
