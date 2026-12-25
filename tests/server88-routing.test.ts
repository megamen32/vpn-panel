import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { nativeLanUsSelector, nativeVusaEdgePlanner } from "../src/lan-us-selector-native.js";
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

test("server-88 uses the explicitly selected native US lane selector without fallback", () => {
  const { base, regional } = server88FixtureInputs();
  assert.throws(() => renderServer88Config(base, regional, {
    selectUsLane: nativeLanUsSelector("/__missing_bez_server88_us_fixture__/bez-plan"),
  }), /native server-88 US lane selector failed/);
  const plannerBinary = process.env.BEZ_TEST_PLAN_BIN;
  if (!plannerBinary) return;
  const selectUsLane = nativeLanUsSelector(plannerBinary);
  const deIds = ["de-xhttp-h2", "de-grpc"];
  const stableUs = ["us-reality", "us-cdn", "us-cdn2", "us-xhttp-h2"];
  assert.equal(JSON.stringify(renderServer88Config(base, regional, { selectUsLane })),
    JSON.stringify(renderServer88Config(base, regional)));
  for (let mask = 1; mask < 16; mask += 1) {
    const enabledEndpointIds = new Set([...deIds, "us-grpc", ...stableUs.filter((_, i) => mask & (1 << i))]);
    assert.equal(
      JSON.stringify(renderServer88Config(base, regional, { enabledEndpointIds, selectUsLane })),
      JSON.stringify(renderServer88Config(base, regional, { enabledEndpointIds })), `mask ${mask}`,
    );
  }
  assert.throws(() => renderServer88Config(base, regional, {
    selectUsLane, enabledEndpointIds: new Set([...deIds, "us-grpc"]),
  }), /US LAN transport pool has no enabled endpoint/);
  const missingOutbound = { ...regional, outbounds: regional.outbounds.filter(({ tag }) => tag !== "to-us-xhttp-h2") };
  assert.throws(() => renderServer88Config(base, missingOutbound, { selectUsLane }),
    /US LAN transport pool is missing an outbound/);
});


test("server-88 generator validates explicit native selector settings before config or DB", () => {
  const root = fileURLToPath(new URL("../", import.meta.url));
  const result = spawnSync(process.execPath, ["--import", "tsx", "src/cli/_gen-server88-config.ts"], {
    cwd: root, encoding: "utf8", timeout: 10000, env: {
      PATH: process.env.PATH,
      DOTENV_CONFIG_PATH: "/__bez_no_dotenv_fixture__/config",
      VPN_PANEL_INFRA_CONFIG: fileURLToPath(new URL("../config/infrastructure.example.json", import.meta.url)),
      BEZ_SERVER88_US_LANE_PLAN_BIN: "relative",
    },
  });
  assert.equal(result.status, 1, result.stderr);
  assert.equal(result.stdout, "");
  assert.match(result.stderr, /native server-88 US lane selector requires an absolute executable path/);
  assert.doesNotMatch(result.stderr, /DATABASE_URL is required/);
});

test("server-88 renderer consumes the VUSA edge rule plan instead of ignoring a selected planner", () => {
  const { base, regional } = server88FixtureInputs();
  assert.throws(() => renderServer88Config(base, regional, {
    planVusaEdge: nativeVusaEdgePlanner("/__missing_bez_vusa_fixture__/bez-plan"),
  }), /native server-88 VUSA planner failed/);
  const plannerBinary = process.env.BEZ_TEST_PLAN_BIN;
  if (!plannerBinary) return;
  const options = { selectUsLane: nativeLanUsSelector(plannerBinary), planVusaEdge: nativeVusaEdgePlanner(plannerBinary) };
  const sharedLane = ["in-lan-smart-tls", "in-lan-smart-http"];
  const oldManaged = { type: "field", balancerTag: "us-auto", inboundTag: sharedLane,
    domain: ["domain:challenges.cloudflare.com", "domain:antigravity.google"] };
  const unrelated = { ...oldManaged, domain: ["domain:antigravity.google", "domain:arbitrary.example.test"] };
  const prior = renderServer88Config(base, regional);
  base.routing.rules = [oldManaged, unrelated, ...base.routing.rules, oldManaged];
  const native = renderServer88Config(base, regional, options);
  assert.equal(JSON.stringify(native), JSON.stringify(renderServer88Config(base, regional)));
  assert.equal(native.routing.rules.filter((rule) => rule.domain?.includes("domain:challenges.cloudflare.com")).length, 0);
  assert.equal(native.routing.rules.filter((rule) => rule.domain?.includes("domain:arbitrary.example.test")).length, 1);
  assert.equal(native.routing.rules.length, prior.routing.rules.length + 1);
  assert.ok(native.routing.rules.findIndex(({ domain }) => domain?.includes("domain:gweb-jetski.appspot.com"))
    < native.routing.rules.findIndex(({ domain, inboundTag }) => !domain?.length && inboundTag?.includes("in-lan-smart-tls")));
  base.routing.rules = base.routing.rules.filter(({ domain, inboundTag }) => domain?.length || !inboundTag?.includes("in-lan-smart-tls"));
  assert.throws(() => renderServer88Config(base, regional, options), /LAN Smart Edge DE routing rule is missing/);
});
