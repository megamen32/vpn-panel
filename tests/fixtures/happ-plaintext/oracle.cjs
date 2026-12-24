const assert = require("node:assert/strict");
const fs = require("node:fs");
const Fastify = require("fastify");
const ts = require("typescript");
const { z } = require("zod");

(async () => {
  const app = Fastify();
  const source = fs.readFileSync("src/server.ts", "utf8");
  const a = source.indexOf('  app.get("/sub/:token/happ"');
  const b = source.indexOf('  app.get("/sub/:token/happ-json"', a + 1);
  assert(a >= 0 && b > a);
  const compiled = ts.transpileModule(source.slice(a, b), {
    compilerOptions: { target: ts.ScriptTarget.ES2022 },
  }).outputText;
  const calls = [];
  new Function("app", "z", "pool", "bundleByToken", "happHeaders", "captureHwid",
    "getUserRoutingEnabled", "happRoutingLink", "loadSmartDnsPolicy", "config",
    "plainSubscription", "secure", compiled)(
    app, z, null,
    async (_pool, token) => {
      calls.push("lookup");
      if (token === "absent-fixture") return null;
      assert(["off-fixture", "on-fixture", "empty-fixture"].includes(token));
      return { accountId: token };
    },
    async (reply) => { calls.push("metadata"); reply.header("profile-title", "fixture-profile"); },
    async () => { calls.push("capture"); },
    async (_pool, id) => { calls.push("flag"); return id !== "off-fixture"; },
    (policy, origin) => {
      assert.deepEqual(policy, {}); assert.equal(origin, "https://panel.invalid");
      calls.push("prefix"); return "route.invalid";
    },
    async () => { calls.push("policy"); return {}; },
    { publicBaseUrl: "https://panel.invalid" },
    (bundle) => { calls.push("plain"); return bundle.accountId === "empty-fixture" ? "\n" : "fixture.invalid/#Ж\n"; },
    {},
  );
  try {
    for (const [token, body] of [
      ["off-fixture", "fixture.invalid/#Ж\n"],
      ["on-fixture", "route.invalid\nfixture.invalid/#Ж\n"],
      ["empty-fixture", "route.invalid\n\n"],
    ]) {
      const http = await app.inject("/sub/" + token + "/happ");
      assert.equal(http.statusCode, 200);
      assert.equal(http.headers["content-type"], "text/plain; charset=utf-8");
      assert.equal(http.headers["profile-title"], "fixture-profile");
      assert.equal(http.body, body);
      assert.deepEqual(calls.splice(0), [
        "lookup", "metadata", "capture", "flag",
        ...(token === "off-fixture" ? [] : ["policy", "prefix"]), "plain",
      ]);
    }
    const missing = await app.inject("/sub/absent-fixture/happ");
    assert.equal(missing.statusCode, 404);
    assert.equal(missing.headers["content-type"], "text/plain; charset=utf-8");
    assert.equal(missing.headers["profile-title"], undefined);
    assert.equal(missing.body, "subscription not found");
    assert.deepEqual(calls, ["lookup"]);
    console.log("TS Happ plaintext: 200/404 exact bytes/MIME/metadata/effect sequence.");
  } finally { await app.close(); }
})().catch(error => { console.error(error); process.exitCode = 1; });
