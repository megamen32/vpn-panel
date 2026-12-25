import assert from "node:assert/strict";
import test from "node:test";
import { server44FullDeOutbound, server44SingBoxConfig, type Server44ServiceClient } from "../src/lan-singbox-config.js";
import { loadServer44Config } from "../src/cli/_gen-server44-config.js";
import type { DbPool } from "../src/db.js";
import type { SecureConfig } from "../src/secure-config.js";
import type { Endpoint } from "../src/types.js";

const secure: SecureConfig = {
  defaults: { fingerprint: "chrome", flow: "xtls-rprx-vision", sni: "ya.ru", domain_strategy: "IPIfNonMatch" },
  nodes: [
    { id: "full-de-relay", address: "full-de.example.test", port: 443, kind: "vless-reality", enabled: true,
      public_key: "full-de-key", short_id: "full-de-id", sni: "full-de.example.test", exit_vps_id: "vpn2-example-com" },
    { id: "de-reality", address: "de.example.test", port: 443, kind: "vless-reality", enabled: true, public_key: "de-key", short_id: "de-id" },
    { id: "de-ws", address: "de.example.test", port: 443, kind: "vless-ws", enabled: true, query: { type: "ws", path: "/de", host: "de.example.test" } },
    { id: "us-reality", address: "us.example.test", port: 443, kind: "vless-reality", enabled: true, public_key: "us-key", short_id: "us-id" },
    { id: "us-hup", address: "us.example.test", port: 443, kind: "vless-httpupgrade", enabled: true, query: { type: "httpupgrade", path: "/us", host: "us.example.test" } },
    { id: "us-xhttp", address: "us.example.test", port: 443, kind: "vless-xhttp", enabled: true, query: { type: "xhttp", path: "/us-xhttp" } },
    { id: "de-grpc", address: "de.example.test", port: 443, kind: "vless-grpc", enabled: true, query: { type: "grpc", serviceName: "de" } },
    { id: "us-disabled", address: "us.example.test", port: 443, kind: "vless-reality", enabled: false },
  ],
  server_configs: { "regional-relays": { relay_uuid: "relay-uuid" } },
  happ: { provider_code: "", auth_key: "", base_url: "https://happ-proxy.com" },
  vps: { host: "", port: 22, username: "root", password: "", private_key: "", passphrase: "", label: "VPS" },
  vps_list: [],
};

const endpoints: Endpoint[] = secure.nodes.map((node, sort_order) => ({
  id: node.id,
  label: node.id,
  kind: node.kind,
  address: node.address,
  port: node.port,
  profile_id: node.id,
  enabled: node.enabled,
  sort_order,
  config: {
    public_key: node.public_key,
    short_id: node.short_id,
    flow: node.flow,
    sni: node.sni,
    fingerprint: node.fingerprint,
    query: node.query,
    exit_vps_id: node.exit_vps_id,
  },
}));

const now = 1_800_000_000_000;
const service: Server44ServiceClient = {
  login: "haos-smart-edge-router", role: "user", account_enabled: true, client_enabled: true,
  expires_at_ms: null, uuid: "11111111-2222-4333-8444-555555555555", endpoints: ["full-de-relay"],
};

test("server44 config exposes non-conflicting regional lanes from enabled database endpoints", () => {
  const config = server44SingBoxConfig(endpoints, secure, [service], now);
  const inbounds = config.inbounds as Array<Record<string, unknown>>;
  assert.deepEqual(
    inbounds.map(({ tag, type, listen_port }) => ({ tag, type, listen_port })),
    [
      { tag: "in-http-us", type: "http", listen_port: 3127 },
      { tag: "in-socks-us", type: "socks", listen_port: 1080 },
      { tag: "in-http-de", type: "http", listen_port: 3128 },
      { tag: "in-socks-de", type: "socks", listen_port: 1081 },
      { tag: "in-http-smart", type: "http", listen_port: 3129 },
    ],
  );

  const outbounds = config.outbounds as Array<Record<string, unknown>>;
  assert.equal(outbounds.some(({ tag }) => tag === "us-xhttp" || tag === "de-grpc"), false);
  assert.deepEqual(outbounds.find(({ tag }) => tag === "de-regional"), {
    type: "urltest", tag: "de-regional", outbounds: ["full-de-relay"],
    url: "https://www.gstatic.com/generate_204", interval: "10s",
  });
  assert.deepEqual(outbounds.find(({ tag }) => tag === "us-regional"), {
    type: "urltest", tag: "us-regional", outbounds: ["us-reality", "us-hup"],
    url: "https://www.gstatic.com/generate_204", interval: "10s",
  });
  assert.equal(outbounds.find(({ tag }) => tag === "full-de-relay")?.uuid, service.uuid);
  assert.equal(outbounds.find(({ tag }) => tag === "us-reality")?.uuid, "relay-uuid");
  assert.equal(outbounds.find(({ tag }) => tag === "us-reality")?.server_port, 23443);

  const rules = (config.route as { rules: Array<Record<string, unknown>> }).rules;
  assert.deepEqual(rules[0], { inbound: ["in-socks-us", "in-socks-de"], action: "sniff" });
  assert.ok(rules.some((rule) => rule.inbound?.includes("in-http-us") && rule.outbound === "us-regional"));
  assert.ok(rules.some((rule) => rule.inbound?.includes("in-socks-de") && rule.outbound === "de-regional"));
  assert.ok(rules.some((rule) => rule.ip_is_private === true && rule.outbound === "direct"));
  assert.ok(rules.some((rule) => rule.domain_suffix?.includes("telegram.org") && rule.outbound === "de-regional"));
  assert.ok(rules.some((rule) => rule.inbound?.includes("in-http-smart") && rule.outbound === "de-regional"));
});

test("server44 config rejects a region without a compatible enabled endpoint", () => {
  assert.throws(
    () => server44SingBoxConfig(endpoints.filter((endpoint) => !endpoint.id.startsWith("us-")), secure, [service], now),
    /server-44 us regional selector has no compatible enabled endpoint/,
  );
});

test("FullDE selection is pure and does not depend on legacy DE transports", () => {
  const facts = structuredClone({ endpoints: endpoints.filter((endpoint) => !endpoint.id.startsWith("de-")), secure, service });
  const before = structuredClone(facts);
  const outbound = server44FullDeOutbound(facts.endpoints, facts.secure, [facts.service], now);
  assert.equal(outbound.tag, "full-de-relay");
  assert.equal(outbound.uuid, service.uuid);
  assert.deepEqual(facts, before);
});

test("FullDE rejects absent, ambiguous, disabled, expired and unassigned service identities", () => {
  const cases: Server44ServiceClient[][] = [[], [service, service],
    [{ ...service, login: "another-account" }], [{ ...service, role: "admin" }],
    [{ ...service, account_enabled: false }], [{ ...service, client_enabled: false }],
    [{ ...service, expires_at_ms: now }], [{ ...service, expires_at_ms: NaN }],
    [{ ...service, uuid: null }], [{ ...service, uuid: "relay-uuid" }],
    [{ ...service, endpoints: ["smart-de-relay", "full-us-relay"] }],
  ];
  for (const clients of cases) assert.throws(
    () => server44FullDeOutbound(endpoints, secure, clients, now), /enabled, unexpired, assigned LAN service client/,
  );
});

test("FullDE rejects catalog mismatch, disabled product, wrong-country exit and unsupported conversion", () => {
  const mutations: Array<(rows: Endpoint[], config: SecureConfig) => void> = [
    (rows) => { rows.splice(0, 1); },
    (rows) => { rows.push(structuredClone(rows[0])); },
    (rows) => { rows[0].enabled = false; },
    (_rows, config) => { config.nodes[0].enabled = false; },
    (rows) => { rows[0].address = "different.example.test"; },
    (rows) => { rows[0].port = 444; },
    (rows) => { rows[0].config.exit_vps_id = "us-exit"; },
    (_rows, config) => { config.nodes[0].exit_vps_id = "us-exit"; },
    (rows) => { rows[0].config.sni = "different.example.test"; },
    (rows) => { rows[0].config.public_key = "different-key"; },
    (rows, config) => { rows[0].config.short_id = ""; config.nodes[0].short_id = ""; },
    (rows) => { rows[0].config.flow = "unsupported"; },
  ];
  for (const change of mutations) {
    const rows = structuredClone(endpoints), config = structuredClone(secure);
    change(rows, config);
    assert.throws(() => server44FullDeOutbound(rows, config, [service], now), /server-44 FullDE/);
  }
});

test("server44 loader uses one read-only snapshot and never creates or re-enables an account", async () => {
  for (const missing of [false, true]) {
    const statements: Array<{ sql: string; args?: unknown[] }> = [];
    const client = { query: async (sql: string, args?: unknown[]) => {
      statements.push({ sql, args });
      if (sql.includes("from endpoints order")) return { rows: endpoints };
      if (sql.includes("from accounts a")) return { rows: missing ? [] : [{ ...service, expires_at: null }] };
      return { rows: [] };
    } } as unknown as Pick<DbPool, "query">;
    const loading = loadServer44Config(client, secure, now);
    if (missing) await assert.rejects(loading, /assigned LAN service client/);
    else assert.equal(((await loading).outbounds as Array<Record<string, unknown>>)
      .find((outbound) => outbound.tag === "full-de-relay")?.uuid, service.uuid);
    assert.equal(statements[0].sql, "BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY");
    assert.equal(statements.at(-1)?.sql, "ROLLBACK");
    assert.deepEqual(statements[2].args, ["haos-smart-edge-router"]);
    assert.equal(statements.length, 4);
    assert.equal(statements.some(({ sql }) => /\b(insert|update|delete|commit)\b/i.test(sql)), false);
  }
});

test("server44 fixture selects the Rust lane planner without silently falling back", async () => {
  const snapshot = () => ({
    query: async (sql: string) => ({
      rows: sql.includes("from endpoints order") ? endpoints
        : sql.includes("from accounts a") ? [{ ...service, expires_at: null }] : [],
    }),
  }) as unknown as Pick<DbPool, "query">;
  await assert.rejects(loadServer44Config(snapshot(), secure, now, {
    plannerBinary: "/__missing_bez_lan_fixture__/bez-plan",
  }), /server-44 native LAN endpoint planner failed/);
  const plannerBinary = process.env.BEZ_TEST_PLAN_BIN;
  if (plannerBinary) {
    assert.equal(
      JSON.stringify(await loadServer44Config(snapshot(), secure, now, { plannerBinary })),
      JSON.stringify(await loadServer44Config(snapshot(), secure, now, {})),
    );
    const withoutUs = { ...secure, nodes: secure.nodes.filter(({ id }) => !id.startsWith("us-")) };
    await assert.rejects(loadServer44Config(snapshot(), withoutUs, now, { plannerBinary }),
      /LAN us-http lane has no enabled compatible endpoints/);
  }
});
