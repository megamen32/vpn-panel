const assert = require("node:assert/strict");
const fs = require("node:fs");
const Fastify = require("fastify");
const ts = require("typescript");
const { z } = require("zod");

(async () => {
  const app = Fastify();
  const source = fs.readFileSync("src/server.ts", "utf8");
  const a = source.indexOf('  app.get("/sub/:token/happ-json"');
  const b = source.indexOf('  app.get("/sub/:token/sing-box"', a + 1);
  assert(a >= 0 && b > a);
  const compiled = ts.transpileModule(source.slice(a, b), {
    compilerOptions: { target: ts.ScriptTarget.ES2022 },
  }).outputText;
  const calls = [];
  const details = {
    "one.invalid": {
      summary: { effectiveObservations: 0, passed: 0, stages: [
        { stageId: "telegram", medianMs: 12 }, { stageId: "throughput", medianMbps: 5.5 },
      ] },
      matrix: [
        { targetId: "external-mac", client: "not-xray", effectiveObservations: 9, passed: 9, stages: [] },
        { targetId: "external-mac", client: "xray", effectiveObservations: 4, passed: 3, stages: [
          { stageId: "telegram", medianMs: 12 }, { stageId: "throughput", medianMbps: 5.5 },
        ] },
      ],
    },
    "two.invalid": { summary: null, matrix: [] },
  };
  new Function("app", "z", "pool", "bundleByToken", "happHeaders", "captureHwid",
    "getVpnTestEndpointDetail", "happJsonSubscription", "secure", "loadSmartDnsPolicy", compiled)(
    app, z, null,
    async (_pool, token) => {
      calls.push("lookup");
      if (token === "absent-fixture") return null;
      assert.equal(token, "present-fixture");
      return { accountId: "fixture", endpoints: Object.keys(details).map(id => ({ id })) };
    },
    async () => {},
    async () => {},
    async (_pool, id, n) => {
      assert.equal(n, 3);
      calls.push(id);
      return { endpointId: id, ...details[id] };
    },
    (_bundle, _secure, _policy, quality) => quality,
    null, async () => ({ inert: true }),
  );
  try {
    for (const [query, label, observations, reliability, latencyMs, mbps] of [
      ["", "Все сети", 0, null, 12, 5.5],
      ["?target=external-mac", "Mac", 4, 75, 12, 5.5],
      ["?target=external-wireless-android", "Android", 0, null, null, null],
      ["?target=lan-server44", "LAN", 0, null, null, null],
    ]) {
      const http = await app.inject("/sub/present-fixture/happ-json" + query);
      assert.equal(http.statusCode, 200);
      assert.match(http.headers["content-type"], /^application\/json(?:;|$)/);
      assert.deepEqual(http.json(), [
        { endpointId: "one.invalid", observations, reliability, latencyMs, mbps, source: label },
        { endpointId: "two.invalid", observations: 0, reliability: null, latencyMs: null, mbps: null, source: label },
      ]);
      assert.deepEqual(calls.splice(0), ["lookup", "one.invalid", "two.invalid"]);
    }
    const missing = await app.inject("/sub/absent-fixture/happ-json");
    assert.equal(missing.statusCode, 404);
    assert.match(missing.headers["content-type"], /^application\/json(?:;|$)/);
    assert.deepEqual(missing.json(), { error: "subscription not found" });
    assert.deepEqual(calls.splice(0), ["lookup"]);
    // Bare extracted route has Fastify's default Zod error mapping; only
    // verify rejection before DB rather than claiming app-level status parity.
    assert((await app.inject("/sub/present-fixture/happ-json?target=unknown")).statusCode >= 400);
    assert.deepEqual(calls, []);
    console.log("TS Happ JSON: 4 quality receipts, absent 404, invalid query rejected before lookup.");
  } finally { await app.close(); }
})().catch(error => { console.error(error); process.exitCode = 1; });
