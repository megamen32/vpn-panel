import assert from "node:assert/strict";
import test from "node:test";
import { classifyCurlProbe, loadRestrictedServicesCatalog } from "../src/restricted-services.js";
import { buildProbeLanes, probeConsumerPath } from "../src/cli/probe-restricted-services.js";

test("HTTP 5xx stays an observed HTTP reply but never counts as successful service reachability", () => {
  const result = classifyCurlProbe(0, "503\t0.2\t192.0.2.1");
  assert.equal(result.reachable, false);
  assert.equal(result.httpCode, 503);
  assert.match(result.error!, /HTTP 503/);
});

test("the configured consumer lane uses router DNS and current LAN targets", async () => {
  const catalog = await loadRestrictedServicesCatalog();
  const lanes = buildProbeLanes(catalog);
  const consumer = lanes.find(l => l.kind === "consumer");
  assert.equal(consumer?.dnsServer, "10.77.0.10");
  assert.equal(catalog.lanEdgeIp, "203.0.113.1");
  assert.ok(catalog.lanProxies.every(p => !p.url.includes("10.77.0.41")));
});

test("consumer DNS failure is reported without a misleading TLS bypass", async () => {
  let curls = 0;
  const result = await probeConsumerPath("https://account.minimax.io/", "10.77.0.10", 1, {
    resolve4: async () => { throw Object.assign(new Error("DNS refused"), {code:"ESERVFAIL"}); },
    curl: async () => {curls++; throw new Error("must not run");},
  });
  assert.equal(curls, 0);
  assert.equal(result.reachable, false);
  assert.equal(result.dnsCode, "ESERVFAIL");
  assert.equal(result.httpCode, null);
});

test("consumer TLS uses an address just returned by router DNS with original URL and SNI", async () => {
  const result = await probeConsumerPath("https://account.minimax.io/", "10.77.0.10", 1, {
    resolve4: async (host, server) => {assert.equal(host,"account.minimax.io");assert.equal(server,"10.77.0.10");return ["203.0.113.1"];},
    curl: async (url, lane, attempt) => {
      assert.equal(url,"https://account.minimax.io/");assert.equal(lane.resolveIp,"203.0.113.1");assert.equal(lane.kind,"sni");
      return {attempt,startedAt:new Date().toISOString(),durationMs:10,curlExitCode:0,reachable:true,httpCode:200,latencyMs:10,remoteIp:lane.resolveIp,error:null};
    },
  });
  assert.equal(result.dnsCode,"NOERROR");
  assert.deepEqual(result.dnsAnswers,["203.0.113.1"]);
  assert.equal(result.reachable,true);
});
