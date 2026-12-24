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
  const source = slice("src/subscriptions.ts", "export function singBoxSubscription(", "function uniqueSorted(")
    .replace(/^export /, "");
  const renderer = compile([
    "orderedSubscriptionEndpoints", "singBoxOutboundFromEndpoint", "isAutomaticEndpoint", "singBoxRuRuleSets",
  ], source + "\nreturn singBoxSubscription;")(
    rows => rows,
    row => row.output,
    row => row.auto,
    url => { assert.equal(url, "https://panel.invalid"); return [{ tag: "inert-rule" }]; },
  );
  const app = Fastify();
  const events = [];
  const manual = { id: "manual", auto: false, output: { tag: "manual", server: "manual.invalid" } };
  const automatic = { id: "fixture.invalid", auto: true, output: { tag: "fixture.invalid", server: "fixture.invalid" } };
  const bundle = endpoints => ({ endpoints, accountId: "fixture" });
  compile(["app", "z", "pool", "bundleByToken", "captureHwid", "singBoxSubscription", "secure", "config"],
    slice("src/server.ts", '  app.get("/sub/:token/sing-box"', '  app.get("/sub/:token/clash"'))(
    app, z, null,
    async (_pool, token) => {
      events.push("lookup");
      if (token === "absent-fixture") return null;
      assert(["manual-fixture", "mixed-fixture", "empty-fixture"].includes(token));
      return bundle(token === "manual-fixture" ? [manual] : token === "mixed-fixture" ? [manual, automatic, { id: "discard", auto: true, output: null }] : []);
    },
    async () => { events.push("capture"); },
    renderer, {}, { publicBaseUrl: "https://panel.invalid" },
  );
  try {
    const captured = {};
    for (const [mode, ru] of [["", true], ["?mode=all", false], ["?mode=ru", true]]) {
      const http = await app.inject("/sub/mixed-fixture/sing-box" + mode);
      assert.equal(http.statusCode, 200);
      assert.match(http.headers["content-type"], /^application\/json(?:;|$)/);
      const body = http.json();
      captured[mode || "default"] = body;
      assert.deepEqual(body.outbounds[0], { type: "selector", tag: "proxy", outbounds: ["auto", "manual", "fixture.invalid"], default: "auto" });
      assert.deepEqual(body.outbounds[1].outbounds, ["fixture.invalid"]);
      assert.deepEqual(body.outbounds.slice(2, 4), [manual.output, automatic.output]);
      assert.deepEqual(body.route.rule_set, ru ? [{ tag: "inert-rule" }] : undefined);
      assert.deepEqual(events.splice(0), ["lookup", "capture"]);
    }
    const manualOnly = await app.inject("/sub/manual-fixture/sing-box?mode=all");
    captured.manual = manualOnly.json();
    assert.deepEqual(manualOnly.json().outbounds[0], { type: "selector", tag: "proxy", outbounds: ["manual"], default: "manual" });
    assert.equal(manualOnly.json().outbounds.some(row => row.tag === "auto"), false);
    assert.deepEqual(events.splice(0), ["lookup", "capture"]);
    assert.equal((await app.inject("/sub/empty-fixture/sing-box")).statusCode, 500);
    assert.deepEqual(events.splice(0), ["lookup", "capture"]);
    const absent = await app.inject("/sub/absent-fixture/sing-box");
    assert.equal(absent.statusCode, 404);
    assert.match(absent.headers["content-type"], /^application\/json(?:;|$)/);
    assert.deepEqual(absent.json(), { error: "subscription not found" });
    assert.deepEqual(events.splice(0), ["lookup"]);
    assert((await app.inject("/sub/mixed-fixture/sing-box?mode=wrong")).statusCode >= 400);
    assert.deepEqual(events, []);
    assert.throws(() => renderer(bundle([]), {}), /no sing-box compatible endpoints/);
    assert.throws(() => renderer(bundle([manual]), {}), /needs the public base URL/);
    if (process.argv.includes("--capture")) console.log(JSON.stringify(captured, null, 2));
    else console.log("TS sing-box route: selector/auto/empty/missing/mode outcomes on inert inputs.");
  } finally { await app.close(); }
})().catch(error => { console.error(error); process.exitCode = 1; });
