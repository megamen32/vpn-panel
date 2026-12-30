import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import { server88FixtureConfig } from "./fixtures/server88-config.js";


test("server-88 LAN Smart Edge balances only the verified DE transports", async () => {
  const config = await server88FixtureConfig() as {
    routing: { balancers: Array<{ tag: string; selector: string[]; fallbackTag: string }> };
    observatory: { subjectSelector: string[] };
  };
  const proxy = config.routing.balancers.find((balancer) => balancer.tag === "proxy");

  assert.deepEqual(proxy?.selector, ["de-xhttp-h2", "de-grpc"]);
  assert.equal(proxy?.fallbackTag, "de-xhttp-h2");
  assert.deepEqual(config.observatory.subjectSelector.slice(0, 2), ["de-xhttp-h2", "de-grpc"]);
});

test("GitHub has no LAN Smart Edge override and stays on ordinary direct DNS", async () => {
  const config = await server88FixtureConfig() as {
    routing: { rules: Array<{ domain?: string[]; inboundTag?: string[]; outboundTag?: string; balancerTag?: string }> };
  };
  const githubRule = config.routing.rules.find(
    (rule) => rule.domain?.includes("domain:github.com") && rule.inboundTag?.includes("in-lan-smart-tls"),
  );
  assert.equal(githubRule, undefined);
});

test("server-88 canonical config preserves the mandatory transparent inbound across deploy-all", async () => {
  const config = await server88FixtureConfig() as {
    inbounds: Array<{ tag?: string; sniffing?: { enabled?: boolean; destOverride?: string[] } }>;
    routing: { rules: Array<{ comment?: string; outboundTag?: string }> };
  };
  const inbound = config.inbounds.find((item) => item.tag === "in-tproxy-telegram");

  assert.equal(inbound?.sniffing?.enabled, true);
  assert.deepEqual(inbound?.sniffing?.destOverride, ["http", "tls"]);
  assert.equal(config.routing.rules.some((rule) => rule.comment === "vpn-panel:github-transparent-route"), false);
});
