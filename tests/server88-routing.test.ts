import assert from "node:assert/strict";
import { renderServer88Config } from "../src/server88-config.js";
import { server88FixtureConfig, server88FixtureInputs } from "./fixtures/server88-config.js";
import test from "node:test";

const config = await server88FixtureConfig() as {
  inbounds: Array<{ tag: string; port: number }>;
  routing: {
    balancers: Array<{ tag: string; selector: string[]; fallbackTag?: string }>;
    rules: Array<{ inboundTag?: string[]; balancerTag?: string }>;
  };
  observatory: { subjectSelector: string[]; probeInterval?: string };
};

test("server-88 LAN HTTP ports use redundant tested regional pools", () => {
  const inbounds = new Map(config.inbounds.map((inbound) => [inbound.port, inbound.tag]));
  assert.equal(inbounds.get(3127), "in-http-us");
  assert.equal(inbounds.get(3128), "in-http-all");

  const balancers = new Map(config.routing.balancers.map((balancer) => [balancer.tag, balancer]));
  const usAuto = balancers.get("us-auto");
  assert.ok(usAuto);
  assert.ok(usAuto.selector.length > 0);
  assert.equal(usAuto.fallbackTag, usAuto.selector.at(-1));
  assert.deepEqual(usAuto.strategy, { type: "leastPing" });
  assert.deepEqual(balancers.get("proxy"), {
    tag: "proxy",
    selector: ["de-xhttp-h2", "de-grpc"],
    fallbackTag: "de-xhttp-h2",
    strategy: { type: "leastPing" },
  });

  assert.equal(config.observatory.probeInterval, "10s");
  assert.deepEqual(config.observatory.subjectSelector, [...balancers.get("proxy")!.selector, ...usAuto.selector]);

  assert.equal(
    config.routing.rules.find((rule) => rule.inboundTag?.includes("in-http-us"))?.balancerTag,
    "us-auto",
  );
  assert.equal(
    config.routing.rules.find((rule) => rule.inboundTag?.includes("in-http-all"))?.balancerTag,
    "proxy",
  );
});


test("server-88 canonical assembly rejects a source missing a required shared listener", () => {
  const { base, regional } = server88FixtureInputs();
  base.inbounds = (base.inbounds as Array<{ port: number }>).filter((inbound) => inbound.port !== 3127);
  assert.throws(() => renderServer88Config(base, regional), /missing us-http port 3127/);
});
