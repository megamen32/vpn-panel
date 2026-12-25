// Synthetic only; run with the combined suite, never against a live app.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const Fastify = require("fastify");
const ts = require("typescript");
const { z } = require("zod");
const { smartDnsMobileconfig } = require("../../../src/mobileconfig.ts");

(async () => {
  const app = Fastify();
  const legacy = fs.readFileSync("src/server.ts", "utf8");
  const a = legacy.indexOf('  app.get("/sub/:token/qr"');
  const b = legacy.indexOf("  async function happHeaders", a);
  assert(a >= 0 && b > a);
  const compiled = ts.transpileModule(legacy.slice(a,b), {
    compilerOptions: { target: ts.ScriptTarget.ES2022 },
  }).outputText;
  const calls = [];
  const login = 'A & B "<C>"';
  new Function("app","z","pool","bundleByToken","subscriptionUrl","config","QRCode",
    "getSmartDnsClient","smartDnsMobileconfig","smartDnsModeClientId",compiled)(
    app,z,null,
    async (_pool, token) => {
      calls.push("lookup");
      return token === "absent-fixture" ? null : { accountId:token, login, token:"dummy-fixture" };
    },
    (base, token, format) => base + "/sub/" + token + "/" + format,
    { publicBaseUrl:"https://panel.invalid" },
    { toString: async (url, opts) => {
      calls.push("encode");
      assert.equal(url, "https://panel.invalid/sub/dummy-fixture/plain");
      assert.deepEqual(opts, {type:"svg",width:400,margin:1});
      return '<svg xmlns="http://www.w3.org/2000/svg"/>';
    } },
    async (_pool,id) => { calls.push("dns"); return {enabled:id !== "dns-disabled",client_id:"fixture-client"}; },
    input => smartDnsMobileconfig({...input,dohUrl:"https://dns.invalid/query?a=one&b=two",
      serverAddresses:["198.51.100.1","198.51.100.2"]}),
    (id, mode) => id + "-" + mode,
  );
  try {
    let rsp = await app.inject("/sub/present-fixture/qr");
    assert.equal(rsp.statusCode,200);
    assert.match(rsp.headers["content-type"], /^image\/svg\+xml(?:;|$)/);
    assert.equal(rsp.headers["cache-control"],"private, no-store");
    assert.equal(rsp.body,'<svg xmlns="http://www.w3.org/2000/svg"/>');
    assert.deepEqual(calls.splice(0),["lookup","encode"]);
    for (const [query, label] of [["","Full"],["?mode=smart","Smart"]]) {
      rsp = await app.inject("/sub/present-fixture/smart-dns.mobileconfig"+query);
      assert.equal(rsp.statusCode,200);
      assert.match(rsp.headers["content-type"], /^application\/x-apple-aspen-config(?:;|$)/);
      assert.equal(rsp.headers["cache-control"],"no-store");
      assert.equal(rsp.headers["content-disposition"],'attachment; filename="bezvpn-smart-dns-A-B-C-.mobileconfig"');
      assert(rsp.body.includes("BezVPN Smart DNS "+label+" - A &amp; B &quot;&lt;C&gt;&quot;"));
      assert(rsp.body.includes("https://dns.invalid/query?a=one&amp;b=two"));
      assert.deepEqual(calls.splice(0),["lookup","dns"]);
    }
    for (const [url, body, effects] of [
      ["absent-fixture/qr","subscription not found",["lookup"]],
      ["absent-fixture/smart-dns.mobileconfig","subscription not found",["lookup"]],
      ["dns-disabled/smart-dns.mobileconfig","smart dns profile not found",["lookup","dns"]],
    ]) {
      const http=await app.inject("/sub/"+url);
      assert.equal(http.statusCode,404);
      assert.equal(http.body,body);
      assert.deepEqual(calls.splice(0),effects);
    }
    console.log("TS mobileconfig and QR presentation boundaries checked.");
  } finally { await app.close(); }
})().catch(error => { console.error(error); process.exitCode = 1; });
