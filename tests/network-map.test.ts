import { getInfrastructureConfig } from "../src/infrastructure-config.js";
import assert from "node:assert/strict";
import test from "node:test";

import { networkMapPage, type NetworkMapStatus } from "../src/network-map.js";

const status: NetworkMapStatus = {
  checkedAt: "2026-10-25T12:00:00.000Z",
  router: {
    reachable: true,
    address: "10.77.0.10",
    wanAddress: "192.0.2.17",
    services: [
      { name: "dnsmasq", state: "running", note: "" },
      { name: "haproxy", state: "stopped", note: "" },
      { name: "xray", state: "stopped", note: "" },
    ],
    dns: {
      upstream: "10.77.0.12",
      policyDomains: 98,
      policyDomainList: ["ajay.app", "akadns.net", "youtube.com"],
      policyDomainTotal: 100,
      policyMissingDomains: ["models.dev", "puter.com"],
      scopeDomains: 4,
      scopeAddresses: 38,
    },
    desync: {
      running: true,
      pid: "22604",
      strategy: "synack",
      scopeDomains: ["discord.com", "discord.gg"],
      addresses: 38,
      addressList: ["192.0.2.16", "104.154.124.27", "192.0.2.15"],
    },
  },
  server: {
    address: "10.77.0.11",
    services: [{ name: "smart-dns.service", state: "running", note: "DNS-шлюз" }],
  },
  lanResolver: {
    address: "10.77.0.12",
    host: "homeassistant.lan",
    state: "running",
  },
  dnsChecks: [
    { name: "api.telegram.org", viaSmartDns: "203.0.113.1", viaPublic: "149.154.166.110", meaning: "в политике панели" },
  ],
  edges: [
    {
      id: "vusa",
      label: "vusa",
      address: "192.0.2.10",
      port: 443,
      kind: "smart-edge",
      enabled: true,
      latencyMs: 120,
      speedMbps: null,
      exitIp: "192.0.2.10",
      sites: [{ label: "Telegram", code: "tg", ms: 120, ok: true }],
      checkedAt: "2026-10-25T11:00:00.000Z",
    },
  ],
};

test("the network map draws the topology as a picture and shows the live state", () => {
  const html = networkMapPage(status);
  // a drawn diagram, not a text block
  assert.match(html, /<svg viewBox="0 0 1100 900"/);
  assert.match(html, /role="img"/);
  assert.match(html, /aria-label="Схема домашней сети"/);
  assert.match(html, /<marker id="arrow"/);
  // the same graph as mermaid source for the docs
  assert.match(html, /flowchart TD/);
  // topology
  assert.ok(html.includes("РОУТЕР " + status.router.address));
  assert.ok(html.includes(getInfrastructureConfig().networkMap.serverLabel + " " + status.server.address));
  for (const edge of getInfrastructureConfig().vpsRegistry) assert.ok(html.includes(edge.label));
  // the LAN resolver is the HAOS host, not the panel host
  assert.ok(html.includes(status.lanResolver.address));
  assert.ok(html.includes(status.lanResolver.host!));
  // the DPI sits between the panel host and the VPS
  assert.match(html, /DPI ПРОВАЙДЕРА — на домашнем канале/);
  // the LAN path runs through the HAOS add-on, server-100 is the control plane
  assert.match(html, /sing-box :443/);
  assert.match(html, /аддон transparent-smart-edge/);
  // live state
  assert.match(html, /192\.0\.2\.17/);
  assert.match(html, /38 адресов в области/);
  assert.match(html, /98/);
  // services, including a stopped one — the owner must see the real state
  assert.match(html, /dnsmasq/);
  assert.match(html, /остановлено/);
  assert.match(html, /работает/);
  // the scope list and the resolver in use
  assert.match(html, /discord\.com/);
  assert.ok(html.includes("резолвер " + status.lanResolver.address));
  // the fake IP and the DNS check
  assert.match(html, /203\.0\.113\.1/);
  assert.match(html, /149\.154\.166\.110/);
  // the edge row
  assert.match(html, /192\.0\.2\.10/);
});

test("the counters open the lists behind them", () => {
  const html = networkMapPage(status);

  // the two counters are links to the lists
  assert.match(html, /href="#scope-addresses"/);
  assert.match(html, /href="#policy-domains"/);
  // and the lists are on the page with their contents
  assert.match(html, /id="scope-addresses"/);
  assert.match(html, /id="policy-domains"/);
  assert.match(html, /104\.154\.124\.27/);
  assert.match(html, /akadns\.net/);
  // a stale policy copy is called out instead of hiding
  assert.match(html, /models\.dev/);
  assert.match(html, /watchdog/);
});

test("the page is in Russian", () => {
  const html = networkMapPage(status);
  for (const heading of ["Схема сети", "Пути трафика", "Как отвечает DNS", "Точки выхода", "Что такое каждая часть"]) {
    assert.match(html, new RegExp(heading));
  }
  assert.match(html, /Прямой интернет/);
  assert.match(html, /Деск DPI/);
});

test("the network map degrades gracefully when the router is unreachable", () => {
  const html = networkMapPage({
    ...status,
    router: {
      ...status.router,
      reachable: false,
      wanAddress: "unknown",
      services: [],
      desync: { running: false, pid: null, strategy: null, scopeDomains: [], addresses: null, addressList: [] },
      dns: {
        upstream: "10.77.0.12",
        policyDomains: 98,
        policyDomainList: [],
        policyDomainTotal: null,
        policyMissingDomains: [],
        scopeDomains: 4,
        scopeAddresses: 38,
      },
    },
    lanResolver: { address: "10.77.0.12", host: null, state: "unknown" },
  });
  assert.match(html, /не в сети/);
  assert.match(html, /неизвестно/);
});
