const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const Fastify = require("fastify");
const ts = require("typescript");
const { z } = require("zod");
const yaml = require("yaml");
process.env.VPN_PANEL_INFRA_CONFIG = path.resolve("config/infrastructure.example.json");
const { clashSubscription, yamlDocument } = require("../../../src/clash-subscription.ts");

(async () => {
  const app = Fastify();
  const source = fs.readFileSync("src/server.ts", "utf8");
  const a = source.indexOf('  app.get("/sub/:token/clash"');
  const b = source.indexOf('  app.get("/sub/:token/xray-json"', a + 1);
  assert(a >= 0 && b > a);
  const compiled = ts.transpileModule(source.slice(a, b), {
    compilerOptions: { target: ts.ScriptTarget.ES2022 },
  }).outputText;
  const calls = [];
  const endpoints = ["first.invalid", "relay.invalid"].map((id, sort_order) => ({
    id, sort_order, label: sort_order ? "null" : "Канал: #тест", kind: "hysteria2", enabled: true,
    address: id, port: 443, profile_id: id, config: { sni: id },
  }));
  const secure = { defaults: { fingerprint: "chrome", flow: "", sni: "panel.invalid" } };
  const makeBundle = endpoints => ({
    accountId: "fixture", xrayUuid: "11111111-1111-4111-8111-111111111111", endpoints,
  });
  new Function("app", "z", "pool", "bundleByToken", "captureHwid",
    "clashSubscription", "secure", "config", compiled)(
    app, z, null,
    async (_pool, token) => {
      calls.push("lookup");
      if (token === "absent-fixture") return null;
      assert(["present-fixture", "empty-fixture"].includes(token));
      return makeBundle(token === "empty-fixture" ? [] : endpoints);
    },
    async () => { calls.push("capture"); },
    clashSubscription, secure, { publicBaseUrl: "https://panel.invalid" },
  );
  try {
    const captures = {};
    for (const [mode, ru] of [["default", true], ["ru", true], ["all", false]]) {
      const http = await app.inject("/sub/present-fixture/clash" + (mode === "default" ? "" : "?mode=" + mode));
      assert.equal(http.statusCode, 200);
      assert.equal(http.headers["content-type"], "text/yaml; charset=utf-8");
      const value = yaml.parse(http.body);
      const keys = ["mixed-port", "allow-lan", "mode", "ipv6", "log-level",
        ...(ru ? ["geodata-mode", "geo-auto-update", "geox-url"] : []), "proxies", "proxy-groups", "rules"];
      assert.deepEqual(Object.keys(value), keys);
      assert.deepEqual(value.proxies.map(p => p.server), ["first.invalid", "relay.invalid"]);
      assert.equal(value["proxy-groups"][1].proxies[0], value.proxies[1].name);
      assert.deepEqual(calls.splice(0), ["lookup", "capture"]);
      const comments = http.body.split("\n").filter(line => line.startsWith("# ")).map(line => line.slice(2));
      captures[mode] = { keys, value, comments };
    }
    assert.deepEqual(captures.default, captures.ru);
    const missing = await app.inject("/sub/absent-fixture/clash");
    assert.equal(missing.statusCode, 404);
    assert.deepEqual(missing.json(), { error: "subscription not found" });
    assert.deepEqual(calls.splice(0), ["lookup"]);
    assert.equal((await app.inject("/sub/empty-fixture/clash")).statusCode, 500);
    assert.deepEqual(calls.splice(0), ["lookup", "capture"]);
    assert((await app.inject("/sub/present-fixture/clash?mode=bad")).statusCode >= 400);
    assert.deepEqual(calls, []);
    assert.throws(() => clashSubscription(makeBundle([]), secure), /needs the public base URL/);
    const scalars = ["null", "true", "001", "Канал: #тест", "first\nsecond", "&anchor", "[x]"];
    const escaped = yamlDocument({ scalars }, ["fixture comment"]);
    assert.deepEqual(yaml.parse(escaped), { scalars });
    assert.match(escaped, /^# fixture comment\n/);
    if (process.argv.includes("--capture")) {
      console.log(JSON.stringify({ cases: captures, scalarFixture: { inputs: scalars, legacyYaml: escaped } }, null, 2));
    } else console.log("TS Clash route: 3 YAML documents, scalar types, exact section/array order, status and effects verified.");
  } finally { await app.close(); }
})().catch(error => { console.error(error); process.exitCode = 1; });
