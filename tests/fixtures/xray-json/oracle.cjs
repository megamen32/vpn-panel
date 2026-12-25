const assert = require("node:assert/strict");
const fs = require("node:fs");
const Fastify = require("fastify");
const ts = require("typescript");
const { z } = require("zod");

const slice = (file, first, last) => {
  const code = fs.readFileSync(file, "utf8");
  const a = code.indexOf(first);
  const b = code.indexOf(last, a + first.length);
  assert(a >= 0 && b > a);
  return code.slice(a, b);
};
const compile = (args, code) => new Function(...args, ts.transpileModule(code, {
  compilerOptions: { target: ts.ScriptTarget.ES2022 },
}).outputText);

(async () => {
  const app = Fastify();
  const calls = [];
  const render = compile(["orderedSubscriptionEndpoints", "xrayOutbound", "GOOGLE_DIRECT_DOMAIN_RULES", "GOOGLE_DIRECT_IP_RULES", "ruDomainRules"],
    slice("src/subscriptions.ts", "export function xrayClientSubscription(", "function macosDomainRules(")
      .replace(/^export /, "") + "\nreturn xrayClientSubscription;"
  )(
    rows => rows.filter(row => row.enabled),
    row => row.output,
    ["domain:direct.invalid"], ["198.51.100.0/24"], () => ["domain:ru.invalid"],
  );
  const row = (tag, enabled = true) => ({ enabled, output: { tag, protocol: "fixture", settings: { address: tag + ".invalid" } } });
  const primary = row("primary");
  const relay = row("fixture-relay");
  const diagnostic = row("diag");
  const route = slice("src/server.ts", '  app.get("/sub/:token/xray-json"', "  await app.listen(");
  const SmartDnsPolicyConflictError = class extends Error {};
  compile(["app", "z", "pool", "bundleByToken", "checkHealthApiKey", "captureHwid",
    "diagnosticEndpointsForClient", "xrayClientSubscription", "secure", "SmartDnsPolicyConflictError"], route)(
    app, z, null,
    async (_pool, token) => {
      calls.push("lookup");
      if (token === "absent-fixture") return null;
      assert(["present-fixture", "single-fixture", "empty-fixture"].includes(token));
      return { accountId:"fixture", clientId:"fixture-client", endpoints: token === "present-fixture"
        ? [primary, relay, row("disabled", false)] : token === "single-fixture" ? [primary] : [] };
    },
    request => { calls.push("health-auth"); return request.headers["x-fixture-authorized"] === "yes"; },
    async () => { calls.push("capture"); },
    async (_pool, clientId) => { assert.equal(clientId, "fixture-client"); calls.push("diagnostic-selection");
      return [primary, relay, diagnostic, row("disabled", false)]; },
    render, { defaults: { domain_strategy: "IPIfNonMatch" } }, SmartDnsPolicyConflictError,
  );
  try {
    const captured = {};
    for (const [key, token, query, headers, tags, effects] of [
      ["plain", "present-fixture", "", {}, ["primary","fixture-relay"], ["lookup","capture"]],
      ["diagnostic", "present-fixture", "?diagnostic=1", {"x-fixture-authorized":"yes"},
        ["primary","fixture-relay","diag"], ["lookup","health-auth","capture","diagnostic-selection"]],
      ["single", "single-fixture", "", {}, ["primary"], ["lookup","capture"]],
    ]) {
      const http = await app.inject({url: "/sub/"+token+"/xray-json"+query, headers});
      assert.equal(http.statusCode, 200);
      assert.match(http.headers["content-type"], /^application\/json(?:;|$)/);
      const body = captured[key] = http.json();
      assert.deepEqual(body.outbounds.map(x=>x.tag), [...tags,"direct","block"]);
      assert.deepEqual(body.observatory.subjectSelector, tags);
      assert.equal(body.routing.balancers[0].fallbackTag, tags.find(x=>x.includes("relay")) ?? tags[0]);
      assert.deepEqual(calls.splice(0), effects);
    }
    for (const [url, status, effects] of [
      ["absent-fixture/xray-json",404,["lookup"]],
      ["present-fixture/xray-json?diagnostic=1",403,["lookup","health-auth"]],
      ["present-fixture/xray-json?diagnostic=bad",400,[]],
      ["empty-fixture/xray-json",422,["lookup","capture"]],
    ]) {
      const http = await app.inject("/sub/"+url);
      assert.equal(http.statusCode, status);
      assert.match(http.headers["content-type"], /^application\/json(?:;|$)/);
      assert.equal(typeof http.json().error, "string");
      assert.deepEqual(calls.splice(0), effects);
    }
    if (process.argv.includes("--capture")) console.log(JSON.stringify(captured, null, 2));
    else console.log("TS Xray JSON: 3 success documents, 400/403/404/422 and effect order verified.");
  } finally { await app.close(); }
})().catch(error => { console.error(error); process.exitCode = 1; });
