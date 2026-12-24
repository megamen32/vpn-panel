// Exact Fastify GET and plainSubscription line assembly on synthetic fixtures.
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { createRequire, stripTypeScriptTypes } from "node:module";

const require = createRequire(process.env.VPN_PANEL_TEST_PACKAGE ?? import.meta.url);
const fastify = require("fastify");
const { z } = require("zod");
const [server, subscriptions, fixture, rustAdmission] = await Promise.all([
  readFile(new URL("../../../src/server.ts", import.meta.url), "utf8"),
  readFile(new URL("../../../src/subscriptions.ts", import.meta.url), "utf8"),
  readFile(new URL("plain-subscription-contract.json", import.meta.url), "utf8").then(JSON.parse),
  readFile(new URL("../src/subscription_token.rs", import.meta.url), "utf8"),
]);
function rustSql(name) {
  const match = rustAdmission.match(new RegExp('pub const ' + name + ': &str' + String.raw`\s*=\s*"([\s\S]*?)";`));
  assert.ok(match, name);
  return match[1];
}
function between(source, first, last) {
  const beginning = source.indexOf(first);
  assert.notEqual(beginning, -1, first);
  const end = source.indexOf(last, beginning + first.length);
  assert.notEqual(end, -1, last);
  return source.slice(beginning, end).trim();
}
const handler = between(server, '  app.get("/sub/:token/plain",', '  app.get("/sub/:token/v2ray",');
const renderer = stripTypeScriptTypes([
  between(subscriptions, "export async function bundleByToken(", "export async function bundleByAccount("),
  between(subscriptions, "export function stringConfig(", "/** Fragmentation"),
  between(subscriptions, "const DEFAULT_FRAGMENT", "export function linkSlots("),
  between(subscriptions, "export function endpointIconName(", "/** A public product"),
  between(subscriptions, "export function orderedSubscriptionEndpoints(", "export function v2raySubscription("),
].join("\n")).replaceAll("export function ", "function ").replaceAll("export async function ", "async function ");
const register = new Function(
  "app", "z", "pool", "endpointsForClient", "happHeaders", "captureHwid", "secure", "recordFormat",
  renderer.replace("function allEndpointLinks", "function legacyAllEndpointLinks") +
  "\nfunction allEndpointLinks(...args) { recordFormat(args[0].id); return legacyAllEndpointLinks(...args); }\n" + handler,
);
for (const want of fixture.cases) {
  const app = fastify({ logger: false });
  const calls = [];
  try {
    const privacy = between(server, '  app.addHook("onSend",', '  // Helper: compare a bearer key');
    new Function("app", privacy)(app);
    const pool = {
      async query(sql, params) {
        assert.deepEqual(params, [want.key]);
        assert.equal(sql.includes(want.key), false);
        if (sql.startsWith("select")) {
          assert.equal(sql, rustSql("FIND_ENABLED_BUNDLE_SQL"));
          assert.match(sql, /join vpn_clients vc on vc\.id = st\.client_id/);
          assert.match(sql, /join accounts a on a\.id = vc\.account_id/);
          assert.match(sql, /where st\.token = \$1 and st\.enabled = true and vc\.enabled = true and a\.enabled = true$/);
          calls.push("lookup");
          if (want.key === "fixture-lookup-fails") throw new Error("synthetic lookup unavailable");
          if (want.status === 404) return { rows: [] };
          return { rows: [{
            xray_uuid: fixture.uuid, account_id: "fixture-account", token: want.key,
            client_id: want.key === "fixture-empty" ? "client-empty" : want.key === "fixture-scope-fails" ? "client-scope-fails" : "client",
            endpoint_scope: want.key === "fixture-known" ? "working" : "all",
          }] };
        }
        assert.equal(sql, rustSql("TOUCH_TOKEN_SQL"));
        calls.push("touch:begin");
        await new Promise(resolve => setImmediate(resolve));
        if (want.key === "fixture-touch-fails") throw new Error("synthetic touch unavailable");
        calls.push("touch:done");
        return { rows: [] };
      },
    };
    register(app, z, pool, async (db, clientId, scope) => {
      assert.equal(db, pool);
      calls.push("scope:" + scope);
      if (clientId === "client-scope-fails") throw new Error("synthetic scope unavailable");
      if (clientId === "client-empty") return [];
      assert.equal(clientId, "client");
      return fixture.endpoints.map((endpoint) =>
        endpoint.queryEntries ? { ...endpoint, config: { ...endpoint.config, query: Object.fromEntries(endpoint.queryEntries) } } : endpoint);
    }, async (reply) => {
      calls.push("metadata");
      if (want.key === "fixture-metadata-fails") throw new Error("synthetic metadata unavailable");
      reply.header("profile-title", "BezVPN");
    }, async () => {
      calls.push("capture");
      // The exact current wrapper absorbs capture-storage failure.
      if (want.key === "fixture-capture-fails") {
        await Promise.reject(new Error("synthetic capture unavailable")).catch(() => {});
      }
    }, { defaults: fixture.defaults },
    (id) => { calls.push("format:" + id); });
    const got = await app.inject({ method: "GET", url: "/sub/" + want.key + "/plain" });
    assert.equal(got.statusCode, want.status, want.key);
    assert.equal(got.headers["cache-control"], "no-store", want.key);
    assert.equal(got.payload.includes(want.key), false, want.key);
    if ("body" in want) assert.deepEqual(got.rawPayload, Buffer.from(want.body, "utf8"), want.key);
    if ("contentType" in want) assert.equal(got.headers["content-type"], want.contentType, want.key);
    assert.equal(got.headers["profile-title"], want.profileTitle, want.key);
    assert.deepEqual(calls, want.events, want.key);
    console.log("PASS exact Fastify plain subscription: " + want.key);
  } finally {
    await app.close();
  }
}
