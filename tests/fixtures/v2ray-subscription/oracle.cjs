const assert = require("node:assert/strict");
const fs = require("node:fs");
const Fastify = require("fastify");
const ts = require("typescript");
const { z } = require("zod");

const server = fs.readFileSync("src/server.ts", "utf8");
const source = fs.readFileSync("src/subscriptions.ts", "utf8");
const extract = (text, start, end) => {
  const a = text.indexOf(start);
  const b = text.indexOf(end, a + start.length);
  assert(a >= 0 && b > a);
  return text.slice(a, b);
};
const route = extract(server, '  app.get("/sub/:token/v2ray"', '  app.get("/sub/:token/happ"');
const formatter = extract(source, "export function v2raySubscription(", "function realityOutbound(")
  .replace(/^export /, "");
const compile = (args, code) => new Function(...args, ts.transpileModule(code, {
  compilerOptions: { target: ts.ScriptTarget.ES2022 },
}).outputText);

(async () => {
  const app = Fastify();
  const calls = [];
  const secure = Object.freeze({});
  const pool = Object.freeze({});
  const v2ray = compile(["plainSubscription"], formatter + "\nreturn v2raySubscription;")(
    (bundle, args) => { assert.equal(args, secure); calls.push("plain"); return bundle.plain; },
  );
  compile(["app", "z", "pool", "bundleByToken", "happHeaders", "captureHwid", "v2raySubscription", "secure"], route)(
    app, z, pool, async (db, token) => {
      assert.equal(db, pool); calls.push("lookup");
      if (token === "absent-fixture") return null;
      assert(["empty-fixture", "utf8-fixture"].includes(token));
      return { accountId: "fixture", plain: token === "empty-fixture" ? "\n" : "fixture.invalid/#Ж\n" };
    },
    async (reply) => { calls.push("metadata"); reply.header("profile-title", "fixture-profile"); },
    async (_request, id) => { assert.equal(id, "fixture"); calls.push("hwid"); },
    v2ray, secure,
  );
  try {
    for (const [token, body] of [["empty-fixture", "Cg=="], ["utf8-fixture", "Zml4dHVyZS5pbnZhbGlkLyPQlgo="]]) {
      const http = await app.inject({ method: "GET", url: "/sub/" + token + "/v2ray" });
      assert.equal(http.statusCode, 200);
      assert.equal(http.headers["content-type"], "text/plain; charset=utf-8");
      assert.equal(http.headers["profile-title"], "fixture-profile");
      assert.equal(http.body, body);
      assert.deepEqual(calls.splice(0), ["lookup", "metadata", "hwid", "plain"]);
    }
    const missing = await app.inject({ method: "GET", url: "/sub/absent-fixture/v2ray" });
    assert.equal(missing.statusCode, 404);
    assert.equal(missing.headers["content-type"], "text/plain; charset=utf-8");
    assert.equal(missing.headers["profile-title"], undefined);
    assert.equal(missing.body, "subscription not found");
    assert.deepEqual(calls, ["lookup"]);
    console.log("TS route: 3 synthetic HTTP receipts; 200/404/headers/body/effects verified.");
  } finally { await app.close(); }
})().catch(error => { console.error(error); process.exitCode = 1; });
