import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import { server88FixtureConfig } from "./fixtures/server88-config.js";

import { renderLanSmartEdgeConfig, renderLanSmartEdgeWithTelegramTproxy, withTelegramProxy5Tcp } from "../src/lan-smart-edge.js";
import { loadTelegramTransparentLaneConfig } from "../src/telegram-transparent-lane.js";

test("renders only the DNS-addressable Smart Edge listeners on the backup host", () => {
  const source = {
    log: { loglevel: "warning" },
    inbounds: [
      { tag: "in-http-all", listen: "0.0.0.0", port: 3128, protocol: "http" },
      { tag: "in-lan-smart-http", listen: "10.77.0.41", port: 80, protocol: "dokodemo-door" },
      { tag: "in-lan-smart-tls", listen: "10.77.0.41", port: 443, protocol: "dokodemo-door" },
    ],
    outbounds: [{ tag: "de-regional", protocol: "vless" }],
    routing: { rules: [] },
  };

  const result = renderLanSmartEdgeConfig(source, "10.77.0.40");

  assert.deepEqual(result.inbounds, [
    { tag: "in-lan-smart-http", listen: "10.77.0.40", port: 80, protocol: "dokodemo-door" },
    { tag: "in-lan-smart-tls", listen: "10.77.0.40", port: 443, protocol: "dokodemo-door" },
  ]);
  assert.equal((source.inbounds[1] as { listen: string }).listen, "10.77.0.41");
  assert.deepEqual(result.outbounds, source.outbounds);
  assert.deepEqual(result.routing, source.routing);
});

test("adds the existing Telegram TPROXY candidate only to the backup edge", async () => {
  const config = await loadTelegramTransparentLaneConfig();
  const result = renderLanSmartEdgeWithTelegramTproxy({
    inbounds: [
      { tag: "in-lan-smart-http", listen: "10.77.0.41", port: 80, protocol: "dokodemo-door" },
      { tag: "in-lan-smart-tls", listen: "10.77.0.41", port: 443, protocol: "dokodemo-door" },
    ],
    outbounds: [
      { tag: "direct", protocol: "freedom" },
      { tag: "de-xhttp-h2", protocol: "vless" },
    ],
    routing: { rules: [], balancers: [{ tag: "proxy" }] },
  }, "10.77.0.40", config);

  const inbound = (result.inbounds as Array<Record<string, unknown>>).find((item) => item.tag === "in-tproxy-telegram");
  assert.equal(inbound?.listen, "0.0.0.0");
  assert.equal(inbound?.port, 12555);
  assert.equal(
    (result.routing as { rules: Array<Record<string, unknown>> }).rules.find(
      (rule) => rule.comment === "vpn-panel:telegram-transparent-lane",
    )?.balancerTag,
    "proxy",
  );
});

test("rejects an incomplete source config and non-IPv4 listener", () => {
  assert.throws(() => renderLanSmartEdgeConfig({ inbounds: [] }, "10.77.0.40"), /must contain both/);
  assert.throws(() => renderLanSmartEdgeConfig({ inbounds: [] }, "backup.local"), /IPv4/);
});

test("backup Telegram uses the available US balancer instead of the DE-only group", async () => {
  const config = await loadTelegramTransparentLaneConfig();
  const result = renderLanSmartEdgeWithTelegramTproxy({
    inbounds: [
      { tag: "in-lan-smart-http", port: 80 },
      { tag: "in-lan-smart-tls", port: 443 },
    ],
    outbounds: [],
    routing: { rules: [], balancers: [{ tag: "proxy" }, { tag: "us-auto" }] },
  }, "10.77.0.40", config);
  assert.equal(result.routing.rules.find((rule) => rule.inboundTag?.includes("in-tproxy-telegram"))?.balancerTag, "us-auto");
  assert.equal(config.target.candidate.outboundTag, "proxy");
});

test("standby Telegram TCP uses dedicated smart-US identity while UDP keeps its existing balancer", () => {
  const base = {
    outbounds: [{ tag: "direct", protocol: "freedom" }],
    routing: { rules: [{ type: "field", inboundTag: ["in-tproxy-telegram"], network: "tcp,udp", balancerTag: "us-auto", comment: "vpn-panel:telegram-transparent-lane" }] },
  };
  const config = withTelegramProxy5Tcp(base, {
    proxy5_us_auto_enabled: true,
    telegram_proxy5_client: { id: "telegram-test-identity" },
    private_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    short_ids: ["1234abcd"],
  }) as any;
  const rules = config.routing.rules.filter((rule: any) => rule.comment === "vpn-panel:telegram-transparent-lane");
  assert.deepEqual(rules.map((rule: any) => [rule.network, rule.outboundTag, rule.balancerTag]), [
    ["tcp", "to-us-proxy5-via-panel", undefined],
    ["udp", undefined, "us-auto"],
  ]);
  assert.equal(config.outbounds.find((outbound: any) => outbound.tag === "to-us-proxy5-via-panel").settings.vnext[0].users[0].id, "telegram-test-identity");
  assert.equal(base.outbounds.length, 1, "renderer must not mutate source config");
});

test("server-44 deploy keeps the Telegram TPROXY policy coupled to the edge", async () => {
  const script = await readFile(new URL("../scripts/deploy-server44-lan-smart-edge.sh", import.meta.url), "utf8");

  assert.match(script, /LAN_SMART_EDGE_TPROXY=1/);
  assert.match(script, /VPN_PANEL_SECURE_CONFIG=\/etc\/vpn-panel\/secure\.json/);
  assert.match(script, /telegram-transparent-lane\.nft/);
  assert.match(script, /telegram-transparent-policy\.service/);
  assert.match(script, /xray-lan-edge-telegram-policy\.sh/);
  assert.match(script, /--dry-run/);
  assert.match(script, /trap 'status=\$\?; rollback; exit/);
});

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
