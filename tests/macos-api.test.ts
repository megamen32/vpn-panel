import { mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import assert from "node:assert/strict";
import fastify from "fastify";
import { registerMacosRoutes } from "../src/macos-api.js";
import { desktopRuleDigest } from "../src/desktop-smart-dns-publication.js";
import { MACOS_CONFIG_TOKEN } from "../src/macos-token.js";
import type { SecureConfig } from "../src/secure-config.js";
import { normalizeSmartDnsPolicy } from "../src/smart-dns-policy.js";
import { BEZ_CONTROL_DIRECT_CIDRS } from "../src/routing-rules.js";
import { VPS_REGISTRY } from "../src/vps-registry.js";
import { bundleByToken, plainSubscription } from "../src/subscriptions.js";

const secure: SecureConfig = {
  defaults: { fingerprint: "chrome", flow: "xtls-rprx-vision", sni: "ya.ru", domain_strategy: "IPIfNonMatch" },
  nodes: [],
  server_configs: {},
};

const policy = normalizeSmartDnsPolicy({
  defaultRoute: "proxy",
  localDefaultRoute: "direct",
  directSuffixes: [".ua", "ru"],
  directDomains: ["localhost"],
  proxySuffixes: ["openai.com"],
  proxyDomains: ["www.example.ua"],
  localProxySuffixes: ["telegram.org"],
  localProxyDomains: [],
  vusaProxySuffixes: [],
  vusaProxyDomains: [],
});

const FIXED_UUID = "a5c1b3e1-6fc9-4573-ada5-5022d4fc4b6b";
const OWN_UUID = "b7d2c4f2-7f0a-4683-beb0-6133e5c5c7c8";
const OWN_TOKEN = "own-subscription-token";

/**
 * A pool that answers the two kinds of query the client API makes: the fixed
 * account of the capability token and the account of a subscription token.
 * The token is honoured, so a wrong token resolves to nothing.
 */
const pool = {
  async query(sql: string, params?: unknown[]) {
    if (sql.includes("from accounts where")) {
      return { rows: [{ id: "7", login: "bootstrap", display_name: "Masha", password_hash: "not-used", role: "user", enabled: true }] };
    }
    if (sql.includes("from accounts a")) {
      return { rows: [{ account_id: "7", client_id: "9", display_name: "Masha", login: "bootstrap", xray_uuid: FIXED_UUID, token: "DEMO-abcdefghijklmnopqrstuvwxyzABCDEFGHIJKL" }] };
    }
    if (sql.includes("from subscription_tokens")) {
      if (params?.[0] !== OWN_TOKEN) return { rows: [] };
      return { rows: [{ account_id: "11", client_id: "12", display_name: "Katya", login: "katya", xray_uuid: OWN_UUID, token: OWN_TOKEN }] };
    }
    return {
      rows: [{ id: "de-httpupgrade", label: "DE backup", kind: "vless-httpupgrade", address: "192.0.2.15", port: 443, profile_id: "de-httpupgrade", enabled: true, sort_order: 1, config: { query: { type: "httpupgrade", security: "tls", path: "/hup", host: "vpn2.example.com", sni: "vpn2.example.com" } } }],
    };
  },
} as never;

test("macOS API authenticates bootstrap and returns distinct no-store smart/all configs", async () => {
  const app = fastify();
  registerMacosRoutes(app, { baseUrl: "https://vpn.example.com", pool, secure, loadPolicy: async () => policy });

  const unauthorized = await app.inject({ method: "GET", url: "/api/user/macos-xray-config?mode=smart" });
  assert.equal(unauthorized.statusCode, 401);
  assert.equal(unauthorized.headers["cache-control"], "no-store");
  const wrongToken = await app.inject({ method: "GET", url: "/api/user/macos-xray-config?mode=smart", headers: { authorization: "Bearer wrong-token" } });
  assert.equal(wrongToken.statusCode, 401);

  const auth = `Bearer ${MACOS_CONFIG_TOKEN}`;
  const smart = await app.inject({ method: "GET", url: "/api/user/macos-xray-config?mode=smart", headers: { authorization: auth } });
  const all = await app.inject({ method: "GET", url: "/api/user/macos-xray-config?mode=all", headers: { authorization: auth } });
  assert.equal(smart.statusCode, 200);
  assert.equal(all.statusCode, 200);
  assert.equal(smart.headers["cache-control"], "no-store");
  assert.notEqual(smart.body, all.body);
  assert.doesNotMatch(smart.body, /fixed-subscription-token/);
  assert.doesNotMatch(smart.body, new RegExp(MACOS_CONFIG_TOKEN));
  assert.equal(JSON.parse(smart.body).inbounds.some((inbound: { protocol: string }) => inbound.protocol === "tun"), false);
  assert.equal(JSON.parse(all.body).inbounds.some((inbound: { protocol: string }) => inbound.protocol === "tun"), false);
  assert.equal(JSON.parse(smart.body).routing.rules.at(-1).balancerTag, "bez-de");
  assert.equal(JSON.parse(all.body).routing.rules.at(-1).balancerTag, "bez-all");
  const smartRules = JSON.parse(smart.body).routing.rules as Array<{ domain?: string[]; balancerTag?: string }>;
  for (const domain of ["domain:ua", "full:www.example.ua"]) {
    assert.ok(smartRules.some((rule) => rule.balancerTag === "bez-de" && rule.domain?.includes(domain)), `${domain} must use the Smart VPN balancer`);
  }
  const addresses = JSON.parse(smart.body).outbounds
    .filter((outbound: { protocol: string }) => outbound.protocol === "vless")
    .map((outbound: { settings: { vnext: Array<{ address: string }> } }) => outbound.settings.vnext[0].address);
  assert.ok(addresses.length > 0);
  assert.ok(addresses.every((address: string) => /^\d+\.\d+\.\d+\.\d+$/.test(address)));
  await app.close();
});

test("the config of a subscription token belongs to that account and not to the fixed profile", async () => {
  const app = fastify();
  registerMacosRoutes(app, { baseUrl: "https://vpn.example.com", pool, secure, loadPolicy: async () => policy });

  const response = await app.inject({ method: "GET", url: "/api/user/client-xray-config?mode=all", headers: { authorization: `Bearer ${OWN_TOKEN}` } });
  assert.equal(response.statusCode, 200);
  assert.ok(response.body.includes(OWN_UUID), "the config must carry the uuid of the token owner");
  assert.ok(!response.body.includes(FIXED_UUID), "the config must not carry the uuid of the fixed profile");
  await app.close();
});

test("the macOS bootstrap is served only to a request that presents a token", async () => {
  const app = fastify();
  registerMacosRoutes(app, { baseUrl: "https://vpn.example.com", pool, secure, loadPolicy: async () => policy });

  const anonymous = await app.inject({ method: "GET", url: "/install/bez" });
  assert.equal(anonymous.statusCode, 401);
  assert.equal(anonymous.headers["cache-control"], "no-store");
  assert.ok(!anonymous.body.includes("CONFIG_TOKEN="));

  const unknown = await app.inject({ method: "GET", url: "/install/bez?token=not-a-token" });
  assert.equal(unknown.statusCode, 401);

  const response = await app.inject({ method: "GET", url: `/install/bez?token=${OWN_TOKEN}` });
  assert.equal(response.statusCode, 200);
  assert.equal(response.headers["content-type"], "text/plain; charset=utf-8");
  assert.equal(response.headers["cache-control"], "no-store");
  assert.ok(response.body.includes(`CONFIG_TOKEN="${OWN_TOKEN}"`));
  // The panel capability token must never travel into a bootstrap script.
  assert.ok(!response.body.includes(MACOS_CONFIG_TOKEN));
  await app.close();
});

test("macOS policy endpoint serves the live Smart policy to the local dashboard", async () => {
  const app = fastify();
  registerMacosRoutes(app, { baseUrl: "https://vpn.example.com", pool, secure, loadPolicy: async () => policy });

  const unauthorized = await app.inject({ method: "GET", url: "/api/user/macos-policy" });
  assert.equal(unauthorized.statusCode, 401);

  const auth = `Bearer ${MACOS_CONFIG_TOKEN}`;
  const response = await app.inject({ method: "GET", url: "/api/user/macos-policy", headers: { authorization: auth } });
  assert.equal(response.statusCode, 200);
  assert.equal(response.headers["cache-control"], "no-store");
  const body = JSON.parse(response.body);
  assert.deepEqual(body.protectedDirectCidrs, [...BEZ_CONTROL_DIRECT_CIDRS]);
  assert.deepEqual(body.proxySuffixes, policy.proxySuffixes);
  assert.deepEqual(body.localProxySuffixes, policy.localProxySuffixes);
  assert.deepEqual(body.vusaProxySuffixes, policy.vusaProxySuffixes);
  assert.deepEqual(body.directSuffixes, policy.directSuffixes);
  assert.equal(body.bezRecommendations.schema,1);
  assert.deepEqual(body.bezRecommendations.ai,{country:"auto",maxLatencyMs:2000,minSpeedMbps:5});
  assert.deepEqual(Object.keys(body.bezRecommendations).sort(),["ai","groups","revision","schema","sites"]);
  assert.doesNotMatch(response.body, new RegExp(MACOS_CONFIG_TOKEN));
  const shared = await app.inject({ method: "GET", url: "/api/user/client-policy", headers: { authorization: auth } });
  assert.equal(shared.statusCode, 200);
  assert.equal(shared.body, response.body);
  await app.close();
});

test("Bez endpoint reports use the token owner and keep the newest measurement", async () => {
  const writes: unknown[][] = [];
  const testPool = {
    async query(sql: string, params?: unknown[]) {
      if (sql.includes("insert into bez_endpoint_reports")) {
        assert.match(sql, /excluded\.checked_at > bez_endpoint_reports\.checked_at/);
        writes.push(params ?? []);
        return { rows: [] };
      }
      return (pool as { query: (sql: string, params?: unknown[]) => unknown }).query(sql, params);
    },
  } as never;
  const app = fastify();
  registerMacosRoutes(app, { baseUrl: "https://vpn.example.com", pool: testPool, secure });
  const payload = {
    installation: "09af79db-caf7-4e10-a841-fcdefccc0bad",
    checkedAt: new Date().toISOString(),
    strategy: "maxspeed",
    samples: [{ group: "bez-ai-us", endpoint: "us-cloudflare", reachable: true, latencyMs: 200, speedMbps: 12.5 }],
  };
  const post = { method: "POST" as const, url: "/api/user/bez-endpoint-health" };
  const headers = { authorization: `Bearer ${OWN_TOKEN}` };
  assert.equal((await app.inject({ ...post, payload })).statusCode, 401);
  assert.equal((await app.inject({ ...post, headers, payload: { ...payload, accountId: "7" } })).statusCode, 400);
  assert.equal((await app.inject({ ...post, headers, payload })).statusCode, 202);
  assert.equal(writes.length, 1);
  assert.equal(writes[0][0], "11");
  assert.deepEqual(JSON.parse(String(writes[0][4])), payload.samples);
  await app.close();
});

test("client policy negotiates schema2 groups while preserving old clients and authentication", async () => {
  const app = fastify();
  registerMacosRoutes(app, {baseUrl:"https://vpn.example.com",pool,secure,loadPolicy:async()=>policy});
  const headers={authorization:"Bearer "+MACOS_CONFIG_TOKEN};
  try {
    assert.equal((await app.inject({method:"GET",url:"/api/user/client-policy?schema=2"})).statusCode,401);
    const response=await app.inject({method:"GET",url:"/api/user/client-policy?schema=2",headers});
    assert.equal(response.statusCode,200);
    assert.equal(response.headers["cache-control"],"no-store");
    const publication=response.json().bezRecommendations;
    assert.equal(publication.schema,2);
    assert.equal("ai" in publication,false);
    assert.ok(publication.groups.some((group:{id:string;enabled:boolean})=>group.id==="telegram" && group.enabled));
    const legacy=await app.inject({method:"GET",url:"/api/user/client-policy",headers});
    assert.equal(legacy.json().bezRecommendations.schema,1);
    assert.equal((await app.inject({method:"GET",url:"/api/user/client-policy?schema=3",headers})).statusCode,400);
  } finally {await app.close();}
});

test("an invalid configured group publication never silently substitutes enabled defaults",async()=>{
 const directory=mkdtempSync(join(tmpdir(),"bez-policy-api-"));
 const file=join(directory,"policy.json"),previous=process.env.VPN_PANEL_BEZ_RECOMMENDATIONS_PATH;
 writeFileSync(file,JSON.stringify({schema:2,revision:"2099-01-01.1",sites:{},groups:"broken"}));
 process.env.VPN_PANEL_BEZ_RECOMMENDATIONS_PATH=file;
 const app=fastify();
 registerMacosRoutes(app,{baseUrl:"https://vpn.example.com",pool,secure,loadPolicy:async()=>policy});
 try {
  const response=await app.inject({method:"GET",url:"/api/user/client-xray-config?mode=smart",headers:{authorization:"Bearer "+MACOS_CONFIG_TOKEN}});
  assert.equal(response.statusCode,500);
  assert.ok(!response.body.includes('"bez-ai-us"'));
 } finally {
  await app.close();
  if(previous===undefined)delete process.env.VPN_PANEL_BEZ_RECOMMENDATIONS_PATH;else process.env.VPN_PANEL_BEZ_RECOMMENDATIONS_PATH=previous;
  rmSync(directory,{recursive:true,force:true});
 }
});

test("client policy catalog is scoped to the token owner and bound to the config response", async () => {
  const relayEntry = VPS_REGISTRY.find((entry) => entry.id === "finland");
  assert.ok(relayEntry, "the configured relay entry is available to this fixture");
  const ownEndpoint = {
    id: "de-httpupgrade", label: "Own German exit", kind: "vless-httpupgrade",
    address: relayEntry.publicIp, port: 443, profile_id: "de-httpupgrade", enabled: true, sort_order: 1,
    config: { public_catalog: true, exit_vps_id: "vpn2", relay_entry: true,
      query: { type: "httpupgrade", security: "tls", path: "/hup", sni: "vpn2.example.com" } },
  };
  const notInTopology = { ...ownEndpoint, id: "us-xhttp-h2", label: "US XHTTP H2",
    config: { ...ownEndpoint.config, public_catalog: false } };
  const helsinki = { ...notInTopology, id: "fi-helsinki-relay", label: "Free Helsinki Relay", port: 23448 };
  const privateEndpoint = { ...ownEndpoint, id: "private-other-account", label: "Private", address: "198.51.100.9" };
  const scopedPool = {
    async query(sql: string, params?: unknown[]) {
      if (sql.includes("from client_profiles")) return { rows: params?.[0] === "12" ? [ownEndpoint, notInTopology, helsinki] : [privateEndpoint] };
      return (pool as { query: (sql: string, params?: unknown[]) => unknown }).query(sql, params);
    },
  } as never;
  const app = fastify();
  registerMacosRoutes(app, { baseUrl: "https://vpn.example.com", pool: scopedPool, secure, loadPolicy: async () => policy });
  const headers = { authorization: `Bearer ${OWN_TOKEN}` };
  try {
    assert.equal((await app.inject({ method: "GET", url: "/api/user/client-policy?schema=2&token=" + OWN_TOKEN })).statusCode, 401);
    const response = await app.inject({ method: "GET", url: "/api/user/client-policy?schema=2", headers });
    assert.equal(response.statusCode, 200);
    const catalog = response.json().routeCatalog;
    assert.equal(catalog.schema, 1);
    assert.deepEqual(catalog.routes.map((route: {id:string}) => route.id), ["de-httpupgrade"]);
    assert.deepEqual(response.json().endpointLabels, {
      "de-httpupgrade": "🇩🇪 Own German exit",
      "us-xhttp-h2": "🇺🇸 US XHTTP H2",
      "fi-helsinki-relay": "🇫🇮 Free Helsinki Relay",
    });
    const bundle = await bundleByToken(scopedPool, OWN_TOKEN);
    assert.ok(bundle);
    const subscriptionNames = new Set(plainSubscription(bundle, secure).trim().split("\n")
      .map((link) => decodeURIComponent(new URL(link).hash.slice(1))));
    for (const label of Object.values(response.json().endpointLabels)) {
      assert.ok(subscriptionNames.has(String(label)), "same account snapshot must use the same label");
    }
    assert.equal(catalog.routes[0].declared.exitCountry, "DE");
    assert.equal(catalog.routes[0].entry.vpsId, "finland");
    assert.equal(response.headers["x-bez-route-catalog-revision"], catalog.revision);
    const config = await app.inject({ method: "GET", url: "/api/user/client-xray-config?mode=smart", headers });
    assert.equal(config.statusCode, 200);
    assert.equal(config.headers["x-bez-route-catalog-revision"], catalog.revision);
    assert.ok(config.json().outbounds.some((node: {tag:string}) => node.tag === "us-xhttp-h2"));
    assert.doesNotMatch(response.body, /private-other-account|198\.51\.100\.9/);
    assert.ok(!response.body.includes(OWN_UUID));
    assert.ok(!response.body.includes(OWN_TOKEN));
  } finally { await app.close(); }
});

test("a standalone capability token cannot expose a catalog without its enabled account", async () => {
  const emptyPool = { async query() { return { rows: [] }; } } as never;
  const app = fastify();
  registerMacosRoutes(app, { baseUrl: "https://vpn.example.com", pool: emptyPool, secure, loadPolicy: async () => policy });
  try {
    const response = await app.inject({ method: "GET", url: "/api/user/client-policy?schema=2", headers: { authorization: "Bearer " + MACOS_CONFIG_TOKEN } });
    assert.equal(response.statusCode, 401);
    assert.equal(response.headers["cache-control"], "no-store");
    assert.ok(!response.body.includes("routeCatalog"));
  } finally { await app.close(); }
});

test("client policy reports an unsupported legacy client instead of dropping an enabled egress guard", async () => {
  const directory = mkdtempSync(join(tmpdir(), "bez-guard-policy-api-"));
  const file = join(directory, "policy.json"), previous = process.env.VPN_PANEL_BEZ_RECOMMENDATIONS_PATH;
  writeFileSync(file, JSON.stringify({
    schema: 2, revision: "2099-01-01.1", sites: {},
    groups: [{id:"guarded",name:"Claude",enabled:true,domains:["claude.ai"],country:"us",strategy:"leastping",
      egressGuard:{denyCountries:["RU"],unknown:"block"}}],
  }));
  process.env.VPN_PANEL_BEZ_RECOMMENDATIONS_PATH = file;
  const app = fastify();
  registerMacosRoutes(app, {baseUrl:"https://vpn.example.com",pool,secure,loadPolicy:async()=>policy});
  const headers = {authorization:"Bearer " + OWN_TOKEN};
  try {
    const legacy = await app.inject({method:"GET",url:"/api/user/client-policy",headers});
    assert.equal(legacy.statusCode,409);
    assert.equal(legacy.json().code,"unsupported_policy_capability");
    assert.ok(!legacy.body.includes("bezRecommendations"));
    const modern = await app.inject({method:"GET",url:"/api/user/client-policy?schema=2",headers});
    assert.equal(modern.statusCode,200);
    assert.deepEqual(modern.json().bezRecommendations.groups[0].egressGuard,{denyCountries:["RU"],unknown:"block"});
  } finally {
    await app.close();
    if(previous===undefined)delete process.env.VPN_PANEL_BEZ_RECOMMENDATIONS_PATH;else process.env.VPN_PANEL_BEZ_RECOMMENDATIONS_PATH=previous;
    rmSync(directory,{recursive:true,force:true});
  }
});

test("desktop Smart DNS publication requires backend receipt, schema and authenticated audience", async () => {
  const app = fastify();
  const reviewedRow = {id:"desktop-reviewed",text:"reviewed.example.com",match:"suffix",through:["vpn2"],conditions:["externalDns","internalDns"]} as const;
  const privateRow = {id:"private-lan",text:"private-name.example.com",match:"exact",through:["direct"],conditions:["internalDns"]} as const;
  const scopedPolicy = normalizeSmartDnsPolicy({rules:[{...reviewedRow,through:[...reviewedRow.through],conditions:[...reviewedRow.conditions]},
    {...privateRow,through:[...privateRow.through],conditions:[...privateRow.conditions]}]});
  const row = scopedPolicy.rules.find((candidate) => candidate.id === reviewedRow.id)!;
  const receipt = {accountId:"11",orderedRuleDigests:[desktopRuleDigest(row)]};
  const lookedUp: string[] = [];
  let failProvider = false;
  registerMacosRoutes(app, {baseUrl:"https://vpn.example.com",pool,secure,loadPolicy:async()=>scopedPolicy,
    loadReviewedDesktopSmartDnsPolicy: async id => { lookedUp.push(id); if(failProvider) throw new Error("unavailable"); return receipt; },
  });
  const inject = (url:string, token?:string) => app.inject({method:"GET",url,headers:token ? {authorization:`Bearer ${token}`} : {}});
  const publication = "/api/user/client-policy?schema=2&desktopSmartDns=1&accountId=11";
  try {
    assert.equal((await inject(publication)).statusCode,401);
    assert.equal((await inject(publication,"bad-token")).statusCode,401);
    assert.equal((await inject("/api/user/client-policy?schema=2", OWN_TOKEN)).json().desktopSmartDns,undefined);
    assert.equal((await inject("/api/user/client-policy?schema=1&desktopSmartDns=1", OWN_TOKEN)).json().desktopSmartDns,undefined);
    assert.equal((await inject("/api/user/macos-policy?schema=2&desktopSmartDns=1", OWN_TOKEN)).json().desktopSmartDns,undefined);
    assert.deepEqual(lookedUp,[]);
    const owner=await inject(publication,OWN_TOKEN);
    assert.equal(owner.statusCode,200);
    assert.equal(owner.headers["cache-control"],"no-store");
    assert.deepEqual(Object.keys(owner.json().desktopSmartDns).sort(),["revision","rules"]);
    assert.deepEqual(owner.json().desktopSmartDns.rules,[{...row,conditions:["externalDns"]}]);
    const foreign = await inject(publication,MACOS_CONFIG_TOKEN);
    assert.equal(foreign.statusCode,200);
    assert.equal(foreign.json().desktopSmartDns,undefined);
    assert.deepEqual(lookedUp,["11","7"]);
    failProvider = true;
    const failure = await inject(publication,OWN_TOKEN);
    assert.equal(failure.statusCode,200);
    assert.equal(failure.json().desktopSmartDns,undefined);
  } finally { await app.close(); }
});

test("desktop policy request is default-off on the existing server constructor", async () => {
  const app = fastify();
  registerMacosRoutes(app,{baseUrl:"https://vpn.example.com",pool,secure,loadPolicy:async()=>policy});
  try {
    const response=await app.inject({method:"GET",url:"/api/user/client-policy?schema=2&desktopSmartDns=1",
      headers:{authorization:`Bearer ${OWN_TOKEN}`}});
    assert.equal(response.statusCode,200);
    assert.equal(response.json().desktopSmartDns,undefined);
  } finally { await app.close(); }
});
