import assert from "node:assert/strict";
import test from "node:test";
import { adminPage, testsPage, userDetailPage, vpsPage } from "../src/pages.js";
import type { geoAutoDisplay } from "../src/geo-auto-status.js";

const baseUrl = "https://vpn.example.com";

const endpoints = [
  { id: "smart-de-relay", label: "Smart DE", kind: "relay", enabled: true },
  { id: "us-reality", label: "US Reality", kind: "relay", enabled: true },
  { id: "fi-helsinki-relay", label: "Finland Helsinki", kind: "relay", enabled: true },
];

const checkedAt = new Date().toISOString();

function renderAdminPage(options: {
  users?: unknown[];
  endpoints?: typeof endpoints;
  totalDevices?: number;
  health?: unknown[];
  geoAuto?: ReturnType<typeof geoAutoDisplay>;
}): string {
  return adminPage({
    users: (options.users ?? []) as never,
    endpoints: (options.endpoints ?? endpoints) as never,
    health: (options.health ?? []) as never,
    baseUrl,
    totalDevices: options.totalDevices ?? 0,
    geoAuto: options.geoAuto,
  });
}

function renderUserPage(): string {
  return userDetailPage({
    user: {
      account_id: "14",
      login: "Oleg",
      display_name: "Oleg",
      enabled: true,
      client_enabled: true,
      token: "subscription-token",
      xray_uuid: "uuid-value",
      profiles: ["smart-de-relay"],
      device_count: 0,
      happ_status: null,
      smart_dns_client_id: null,
      smart_dns_enabled: null,
      routing_enabled: false,
    } as never,
    endpoints: endpoints as never,
    health: [],
    slots: [],
    happInstall: null,
    hwids: [],
    smartDnsClient: null,
    baseUrl,
    secure: { vps_list: [], happ: { provider_code: "test" } } as never,
  });
}

function renderVpsPage(): string {
  return vpsPage({
    connected: true,
    system: {
      hostname: "de-vps",
      os: "Ubuntu 22.04 LTS",
      uptime_seconds: 13100000,
      cpu_count: 2,
      cpu_load_1m: 0.4,
      cpu_load_5m: 0.3,
      cpu_load_15m: 0.2,
      cpu_model: "AMD EPYC 7402P",
      mem_total_mb: 957,
      mem_used_mb: 409,
      disk_use_percent: 68,
      disk_used_gb: 6.3,
      disk_total_gb: 9.8,
    } as never,
    xray: {
      running: true,
      pid: 2677771,
      memory_mb: 81,
      cpu_time: "05:11:27",
      uptime: "7-19:41:48",
      version: "Xray 26.6.1",
    },
    singBox: {
      running: true,
      pid: 42,
      memory_mb: 12,
      cpu_time: "00:10:00",
      uptime: "1-00:00:00",
      version: "1.13.14",
    },
    userTraffic: [
      { email: "ru-relay", uplink_bytes: 13_000_000_000, downlink_bytes: 84_360_000_000, online: true },
      { email: "demo-member-a", uplink_bytes: 3_330_000_000, downlink_bytes: 8_711_000_000, online: false },
      { email: "demo-member-b", uplink_bytes: 13_140_000_000, downlink_bytes: 18_100_000_000, online: false },
      { email: "root", uplink_bytes: 206_800_000, downlink_bytes: 356_000_000, online: false },
    ],
    inboundTraffic: [],
    vpsLabel: "DE VPN Server",
    vpsList: [
      { id: "de", host: "95.165.65.65", label: "DE VPN Server" },
      { id: "us", host: "10.77.2.45", label: "USA VPN Server" },
      { id: "fi", host: "10.0.0.6", label: "Finland Helsinki VPN" },
      { id: "tr", host: "", label: "Turkey Istanbul VPN" },
    ],
    activeVpsId: "de",
    allVpsFull: [],
  });
}

function renderTestsPage(): string {
  return testsPage({
    endpoints: endpoints as never,
    health: [
      {
        endpoint_id: "smart-de-relay",
        latency_ms: 393,
        speed_mbps: 10,
        exit_ip: null,
        pass_count: 5,
        fail_count: 0,
        sites: [],
        checked_at: checkedAt,
      },
      {
        endpoint_id: "us-reality",
        latency_ms: 1997,
        speed_mbps: 2,
        exit_ip: null,
        pass_count: 1,
        fail_count: 4,
        sites: [
          { label: "Telegram", code: "telegram", ms: 0, ok: false },
          { label: "YouTube", code: "youtube", ms: 120, ok: true },
        ],
        checked_at: checkedAt,
      },
    ] as never,
    scores: [],
    httpChecks: [
      { id: "telegram", label: "Telegram", url: "https://telegram.org", group: "gate", enabled: false },
    ] as never,
    testTargets: [],
  });
}

/* ── Dashboard ─────────────────────────────────────────────────────── */

test("the first-open dashboard shows the business route and a visual empty state", () => {
  const html = renderAdminPage({ endpoints: [] });

  assert.match(html, /data-business-route="See service health → find a failing lane → open the right control"/);
  assert.match(html, /id="admin-route-map"/);
  assert.match(html, /data-state="empty"/);
  assert.match(html, /id="admin-signal-card"/);
  assert.match(html, /Run a check to create the first signal/);
});

test("the dashboard turns a healthy fleet into a route map and signal", () => {
  const html = renderAdminPage({
    health: endpoints.map((endpoint) => ({
      endpoint_id: endpoint.id,
      latency_ms: 100,
      speed_mbps: 20,
      exit_ip: null,
      pass_count: 5,
      fail_count: 0,
      sites: [],
      checked_at: checkedAt,
    })) as never,
  });

  assert.match(html, /All lanes clear/);
  assert.match(html, /style="--signal:100%"/);
  assert.equal((html.match(/data-route-state="ready"/g) ?? []).length, 3);
  assert.match(html, /aria-label="5 of 5 checks passed"/);
});

test("the dashboard raises a failed relay visually and points to the test center", () => {
  const html = renderAdminPage({
    health: [{
      endpoint_id: "smart-de-relay",
      latency_ms: 900,
      speed_mbps: 1,
      exit_ip: null,
      pass_count: 1,
      fail_count: 4,
      sites: [],
      checked_at: checkedAt,
    }] as never,
  });

  assert.match(html, /data-route-id="smart-de-relay" data-route-state="fail"/);
  assert.match(html, /Needs attention/);
  assert.match(html, /href="\/admin\/tests"/);
  assert.match(html, /Open the test center to see the endpoints that failed/);
});

test("every dashboard metric explains what its numbers mean", () => {
  const html = renderAdminPage({
    users: [
      {
        account_id: "1",
        login: "Oleg",
        display_name: "Oleg",
        enabled: true,
        client_enabled: true,
        token: "t",
        xray_uuid: "u",
        profiles: ["smart-de-relay"],
        device_count: 1,
        happ_status: 10,
        smart_dns_client_id: "dns-1",
        smart_dns_enabled: true,
        routing_enabled: false,
      },
    ],
    health: [
      {
        endpoint_id: "smart-de-relay",
        latency_ms: 100,
        speed_mbps: 10,
        exit_ip: null,
        pass_count: 5,
        fail_count: 0,
        sites: [],
        checked_at: checkedAt,
      },
    ],
    totalDevices: 3,
  });

  assert.match(html, /active of all accounts/);
  assert.match(html, /enabled in the catalog/);
  assert.match(html, /passed the last check/);
  assert.match(html, /devices \/ accounts linked through Happ/);
  assert.match(html, /latest endpoint health check/);
});

test("the dashboard hides the devices placeholder while nothing is linked", () => {
  const empty = renderAdminPage({});

  assert.doesNotMatch(empty, /stat-label">Devices/);

  const withDevices = renderAdminPage({ totalDevices: 2 });

  assert.match(withDevices, /stat-label">Devices/);
});

test("every user card carries one status line with the account state and the DNS state", () => {
  const html = renderAdminPage({
    users: [
      {
        account_id: "1",
        login: "Oleg",
        display_name: "Oleg",
        enabled: true,
        client_enabled: true,
        token: "t",
        xray_uuid: "u",
        profiles: ["smart-de-relay"],
        device_count: 0,
        happ_status: null,
        smart_dns_client_id: "dns-1",
        smart_dns_enabled: true,
        routing_enabled: false,
      },
      {
        account_id: "2",
        login: "vpn2-09",
        display_name: "Pribudov",
        enabled: false,
        client_enabled: true,
        token: "t2",
        xray_uuid: "u2",
        profiles: ["smart-de-relay"],
        device_count: 0,
        happ_status: null,
        smart_dns_client_id: null,
        smart_dns_enabled: null,
        routing_enabled: false,
      },
    ],
  });

  // One status line per card.
  assert.equal((html.match(/class="user-status"/g) ?? []).length, 2);
  // Active and Paused are both spelled out.
  assert.match(html, />Active</);
  assert.match(html, />Paused</);
  // A DNS badge is always there: on for the linked account, off for the other.
  assert.match(html, /DNS on/);
  assert.match(html, /DNS off/);
});

test("the status line of a user card cannot break onto a second line", () => {
  const html = renderAdminPage({
    users: [
      {
        account_id: "1",
        login: "Oleg",
        display_name: "Oleg",
        enabled: true,
        client_enabled: true,
        token: "t",
        xray_uuid: "u",
        profiles: ["smart-de-relay", "full-de-relay", "smart-us-relay"],
        device_count: 0,
        happ_status: null,
        smart_dns_client_id: null,
        smart_dns_enabled: false,
        routing_enabled: false,
      },
    ],
  });

  assert.match(html, /\.user-status\s*\{[^}]*white-space:\s*nowrap/);
});

/* ── Client card ───────────────────────────────────────────────────── */

test("the danger zone of a client card is in English", () => {
  const html = renderUserPage();

  assert.match(html, /<h3>Danger zone<\/h3>/);
  assert.doesNotMatch(html, /data-legacy-/);
  assert.match(html, /Rotating the token invalidates every link/);
  assert.match(html, /This is irreversible/);
});

test("the danger zone of a client card keeps its two-step confirmation", () => {
  const html = renderUserPage();

  assert.match(html, /id="danger-confirm"[^>]*hidden/);
  assert.match(html, /askDanger\('delete'/);
  assert.match(html, /askDanger\('rotate'/);
  assert.match(html, /Yes, delete the account/);
  assert.match(html, /Yes, rotate the token/);
});

test("the client card warns about changes that are not applied yet", () => {
  const html = renderUserPage();

  assert.match(html, /id="unsaved-hint"[^>]*hidden/);
  assert.match(html, /Unsaved changes/);
  assert.match(html, /not applied yet/);
  // The hint is driven by a diff against the loaded state.
  assert.match(html, /hint\.hidden = snapshot\(\) === baseline/);
});

test("saving a new password asks for a confirmation that names the consequence", () => {
  const html = renderUserPage();

  assert.match(html, /confirmUserSettingsSave/);
  assert.match(html, /The current password stops working immediately on every device/);
  assert.match(html, /window\.confirm\(message\)/);
});

/* ── Servers ───────────────────────────────────────────────────────── */

test("the servers page shows a fleet summary above the node tabs", () => {
  const html = renderVpsPage();

  assert.match(html, /id="vps-fleet"/);
  // Every node of the fleet has a row of its own.
  assert.match(html, /DE VPN Server/);
  assert.match(html, /USA VPN Server/);
  assert.match(html, /Finland Helsinki VPN/);
  // The node that serves the panel right now is marked.
  assert.match(html, /fleet-row is-active/);
  assert.match(html, /tag-success">Active</);
  // And every row says when it was checked.
  assert.match(html, /checked just now/);
  assert.match(html, /state is checked on the node's own page/);
  // The summary sits above the node tabs.
  assert.ok(
    html.indexOf('id="vps-fleet"') < html.indexOf("/admin/vps?vps="),
    "the fleet summary must come before the node tabs",
  );
});

test("the destructive server actions name the target and the consequence", () => {
  const html = renderVpsPage();

  assert.match(html, /Stop the Xray process on ' \+ this\.dataset\.node/);
  assert.match(html, /Every VPN connection through this node drops immediately/);
  assert.match(html, /Deploy all endpoints to ' \+ node/);
  assert.match(html, /manual config changes on the node are overwritten/);
  assert.match(html, /Reset the traffic counters on ' \+ this\.dataset\.node/);
  assert.match(html, /Every traffic statistic of this node is cleared/);
  // The node the buttons act on is carried by the button itself.
  assert.match(html, /data-node="DE VPN Server"/);
});

test("the traffic table tells a node and a system account apart from a client", () => {
  const html = renderVpsPage();

  assert.match(html, /tag-info">Node</);
  assert.match(html, /tag-warning">System account</);
  assert.match(html, /tag-neutral">Client</);
});

/* ── Test center ───────────────────────────────────────────────────── */

test("the test center opens with a status bar and one verdict", () => {
  const html = renderTestsPage();

  assert.match(html, /id="test-status-bar"/);
  assert.match(html, /test-status-verdict fail">Failures found</);
  assert.match(html, /test-status-label">Last run</);
  assert.match(html, /test-status-label">Checks passed</);
  assert.match(html, /test-status-label">Checks failed</);
  assert.match(html, /test-status-label">Endpoints</);
});

test("the test center reports an all-alive verdict when nothing failed", () => {
  const html = testsPage({
    endpoints: endpoints as never,
    health: [
      {
        endpoint_id: "smart-de-relay",
        latency_ms: 393,
        speed_mbps: 10,
        exit_ip: null,
        pass_count: 5,
        fail_count: 0,
        sites: [],
        checked_at: checkedAt,
      },
    ] as never,
    scores: [],
    httpChecks: [],
    testTargets: [],
  });

  assert.match(html, /test-status-verdict ok">All alive</);
});

test("the endpoint tiles of the test center are coloured by the last known result", () => {
  const html = renderTestsPage();

  assert.match(html, /test-target-option test-tile-ok/);
  assert.match(html, /test-target-option test-tile-fail/);
  assert.match(html, /test-target-option test-tile-unknown/);
  assert.match(html, /test-tile-state">OK/);
  assert.match(html, /test-tile-state">failed/);
  assert.match(html, /test-tile-state">unchecked/);
});

test("a failed endpoint is raised to the top of the test center tiles", () => {
  const html = renderTestsPage();

  const order = [...html.matchAll(/id="test-endpoint-([a-z0-9-]+)"/g)].map((match) => match[1]);

  assert.deepEqual(order, ["us-reality", "fi-helsinki-relay", "smart-de-relay"]);
});

test("a mandatory test target is checked by default", () => {
  const html = renderTestsPage();

  assert.match(html, /id="test-check-telegram"[^>]*checked/);
});

test("legacy admin chrome remains English outside the bounded geo-auto status section", async () => {
  const { allowlistPage } = await import("../src/smart-dns-allowlist.js");
  const cyrillic = /[а-яА-ЯёЁ]/;

  const adminPages: Record<string, string> = {
    adminPage: renderAdminPage({
      users: [
        {
          account_id: "1",
          login: "Oleg",
          display_name: "Oleg",
          enabled: true,
          client_enabled: true,
          token: "t",
          xray_uuid: "u",
          profiles: ["smart-de-relay"],
          device_count: 1,
          happ_status: 10,
          smart_dns_client_id: "dns-1",
          smart_dns_enabled: true,
          routing_enabled: false,
        },
      ],
    }),
    userDetailPage: renderUserPage(),
    vpsPage: renderVpsPage(),
    testsPage: renderTestsPage(),
    allowlistPage: allowlistPage({
      status: null,
      message: null,
      detectedIp: "203.0.113.10",
      entries: [{ ip: "203.0.113.10", until: Date.now() + 3600000, permanent: false, lastSeen: Date.now(), source: "public-udp" }],
      ttlMs: 86400000,
      serverNow: Date.now(),
      panelBaseUrl: "http://127.0.0.1:8053",
    }),
  };

  // Owner policy requires user-facing operational status in Russian. Keep
  // that bounded geo-auto status section out of the legacy English-chrome
  // assertion below; all other admin content retains the English contract.
  // The shared Russian network-map navigation remains its separate exception.
  const navExceptions = [
    /<div class="sidebar-section-title">Сеть<\/div>/g,
    /<a href="\/admin\/network"[\s\S]*?<\/a>/g,
  ];

  for (const [name, html] of Object.entries(adminPages)) {
    const geoAutoSection = name === "adminPage"
      ? html.match(/<section class="card" id="admin-geo-auto"[\s\S]*?<\/section>/)?.[0] ?? ""
      : "";
    const content = navExceptions.reduce((acc, pattern) => acc.replace(pattern, ""), html.replace(geoAutoSection, ""));
    const match = content.match(cyrillic);
    assert.equal(match, null, `${name} must not render Cyrillic, found "${match?.[0]}"`);
  }
});

test("the bounded geo-auto dashboard section states its Russian route and freshness truthfully", () => {
  const html = renderAdminPage({
    geoAuto: {
      freshness: "Данные устарели; последнее обновление 10.11.2026, 18:00",
      groups: [{
        id: "US", label: "США", state: "Маршрут готов", selected: "США · Proxy5",
        latency: "85 мс", stability: "Успешность/стабильность 95%",
        candidates: "Кандидаты: VPS 1, Proxy5 2 (готовых 2)",
      }],
    },
  });
  const section = html.match(/<section class="card" id="admin-geo-auto"[\s\S]*?<\/section>/)?.[0];
  assert.ok(section, "geo-auto section is present");
  assert.match(section, /Данные устарели; последнее обновление 10\.11\.2026, 18:00/);
  assert.match(section, /США/);
  assert.match(section, /Маршрут готов/);
  assert.match(section, /Выбран: США · Proxy5/);
  assert.match(section, /Задержка: 85 мс/);
  assert.match(section, /Успешность\/стабильность 95%/);
  assert.match(section, /Кандидаты: VPS 1, Proxy5 2 \(готовых 2\)/);
});

test("the network map entry in the shared sidebar is in Russian", () => {
  const html = renderAdminPage({});

  assert.match(html, /<span>Карта сети<\/span>/);
  assert.match(html, /href="\/admin\/network"/);
});

/* ── Test center: the counters of the status bar ────────────────────── */

test("the status bar of the test center says what both failed numbers count", () => {
  const html = renderTestsPage();

  // The fixture: 6 checks passed, 4 checks failed, 1 endpoint failed.
  assert.match(html, /test-status-value ok">6</);
  assert.match(html, /test-status-value fail">4</);
  // Every counter carries its own explanation.
  assert.match(html, /test-status-hint">individual checks that passed</);
  assert.match(html, /test-status-hint">individual checks that did not pass</);
  assert.match(html, /test-status-hint">endpoints by the result of the last run</);
  // And the legend spells the difference between the two numbers out.
  assert.match(
    html,
    /Checks failed counts the individual checks that did not pass; the failed endpoints counter counts the endpoints whose overall result was FAILED\./,
  );
});

test("a failed tile of the test center names the failed check and the time of the last check", () => {
  const html = renderTestsPage();

  // The failed endpoint knows which check did not pass and when it was checked.
  assert.match(html, /test-tile-detail">Failed: Telegram</);
  assert.match(html, /test-tile-time">Last check: just now</);
  // The endpoint without a result says so — nothing is invented.
  assert.match(html, /test-tile-detail">No result yet — the endpoint was not checked in the last run</);
  assert.match(html, /test-tile-time">Last check: never</);
});

test("an endpoint without a result carries an explicit unchecked badge", () => {
  const html = renderTestsPage();

  assert.match(html, /test-tile-state">unchecked</);
  assert.doesNotMatch(html, /test-tile-state">not checked/);
});

test("the failed counter of the test center links to the failed tiles", () => {
  const html = renderTestsPage();

  assert.match(html, /<a class="test-status-link" href="#test-tile-us-reality">1 failed<\/a>/);
  // The anchor points at a tile that really carries the failed state.
  assert.match(html, /class="test-target-option test-tile-fail" id="test-tile-us-reality"/);
});

test("every failed endpoint stays at the top of the test center tiles", () => {
  const html = testsPage({
    endpoints: endpoints as never,
    health: [
      {
        endpoint_id: "us-reality",
        latency_ms: 1997,
        speed_mbps: 2,
        exit_ip: null,
        pass_count: 1,
        fail_count: 4,
        sites: [],
        checked_at: checkedAt,
      },
      {
        endpoint_id: "fi-helsinki-relay",
        latency_ms: null,
        speed_mbps: null,
        exit_ip: null,
        pass_count: 0,
        fail_count: 5,
        sites: [],
        checked_at: checkedAt,
      },
    ] as never,
    scores: [],
    httpChecks: [],
    testTargets: [],
  });

  const order = [...html.matchAll(/id="test-endpoint-([a-z0-9-]+)"/g)].map((match) => match[1]);

  // Both failed endpoints come first and keep the order of the catalog.
  assert.deepEqual(order, ["us-reality", "fi-helsinki-relay", "smart-de-relay"]);
});

test("the test center links to the run history next to the last run", () => {
  const html = renderTestsPage();

  assert.match(html, /<a class="test-status-link" href="#recent-tests">Open the run history<\/a>/);
  // The anchor target is on the same page.
  assert.match(html, /id="recent-tests"/);
});

/* ── Servers ────────────────────────────────────────────────────────── */

test("the CPU tile of the servers page names the load average periods", () => {
  const html = renderVpsPage();

  assert.match(html, /load average 1m \/ 5m \/ 15m: 0\.4 \/ 0\.3 \/ 0\.2/);
});

test("the fleet summary shows the real host of every node", () => {
  const html = renderVpsPage();

  // The host of the node stands next to its human name.
  assert.match(html, /fleet-host" title="Host of the node">95\.165\.65\.65</);
  // A node without a configured host says so instead of leaving a gap.
  assert.match(html, /fleet-host" title="The host of this node is not configured">— host not configured</);
  // The hostname tile shows the real host of the node, not its label.
  assert.match(html, /stat-value" style="font-size:18px">de-vps</);
});

test("the fleet explains where the state of an idle node is read", () => {
  const html = renderVpsPage();

  assert.match(html, /state is checked on the node's own page/);
  assert.doesNotMatch(html, /not checked from this page/);
});

test("the reset of the traffic counters stands apart from the harmless server actions", () => {
  const html = renderVpsPage();

  assert.match(html, /class="vps-danger-row"/);
  assert.ok(
    html.indexOf(">Reset stats<") > html.indexOf(">Connections<"),
    "the reset button must not sit in the row with Config and Logs",
  );
  // And the consequence stands next to the button.
  assert.match(
    html,
    /vps-danger-note">Reset stats clears every traffic counter of <strong>DE VPN Server<\/strong>\. The numbers cannot be restored\./,
  );
});

test("the stop button of the servers page names the process and the node", () => {
  const html = renderVpsPage();

  assert.match(html, />Stop Xray</);
  assert.match(html, /Stop the Xray process on ' \+ this\.dataset\.node/);
  assert.match(html, /vps-action-hint">Stop Xray ends the Xray process on DE VPN Server/);
});

/* ── Dashboard ──────────────────────────────────────────────────────── */

test("the dashboard metric captions say what every number counts", () => {
  const html = renderAdminPage({
    health: [
      {
        endpoint_id: "smart-de-relay",
        latency_ms: 100,
        speed_mbps: 10,
        exit_ip: null,
        pass_count: 5,
        fail_count: 0,
        sites: [],
        checked_at: checkedAt,
      },
    ],
  });

  // Three endpoints in the catalog, all of them enabled.
  assert.match(html, /stat-hint">enabled in the catalog — 3 of 3 endpoints</);
  // One of the checked endpoints passed the last check.
  assert.match(html, /stat-hint">passed the last check — 1 of 1 checked endpoints \(3 in the catalog\)/);
});

test("the health tile of the dashboard leads to the test center", () => {
  const html = renderAdminPage({});

  assert.match(html, /<a class="stat-card stat-card-link" id="admin-health-tile" href="\/admin\/tests">/);
  assert.match(html, /Open the test center to see the endpoints that failed/);
});

test("the endpoints of a user card carry the result of the last check", () => {
  const html = renderAdminPage({
    users: [
      {
        account_id: "1",
        login: "Oleg",
        display_name: "Oleg",
        enabled: true,
        client_enabled: true,
        token: "t",
        xray_uuid: "u",
        profiles: ["smart-de-relay", "smart-us-relay", "fi-helsinki-relay"],
        device_count: 0,
        happ_status: null,
        smart_dns_client_id: null,
        smart_dns_enabled: null,
        routing_enabled: false,
      },
    ],
    health: [
      {
        endpoint_id: "smart-de-relay",
        latency_ms: 100,
        speed_mbps: 10,
        exit_ip: null,
        pass_count: 5,
        fail_count: 0,
        sites: [],
        checked_at: checkedAt,
      },
      {
        endpoint_id: "smart-us-relay",
        latency_ms: 900,
        speed_mbps: 1,
        exit_ip: null,
        pass_count: 1,
        fail_count: 4,
        sites: [],
        checked_at: checkedAt,
      },
    ],
  });

  // A working endpoint, a broken one and an unchecked one.
  assert.match(html, /class="tag tag-success" title="Last check: just now">[^<]*smart-de-relay · works</);
  assert.match(html, /class="tag tag-error" title="Last check: just now">[^<]*smart-us-relay · fails</);
  // Without a health record nothing is claimed about the endpoint.
  assert.match(html, /class="tag tag-neutral" title="Not checked yet">[^<]*fi-helsinki-relay · not checked</);
});

/* ── Client card ────────────────────────────────────────────────────── */

test("the endpoint scope of a client card stands above the save button", () => {
  const html = renderUserPage();

  assert.ok(
    html.indexOf('id="endpoint-scope-block"') < html.indexOf(">Save changes<"),
    "the endpoint scope must come before the save button",
  );
  // And it says that it applies on its own.
  assert.match(html, /apply on their own and reload the page — they are not part of Save changes/);
});

test("the two macOS commands of a client card are told apart", () => {
  const html = renderUserPage();

  assert.match(html, /Copy legacy sing-box command/);
  assert.match(html, /Copy Xray client command/);
  // No button claims to copy an unnamed macOS command.
  assert.doesNotMatch(html, /Copy macOS command/);
});

test("the danger zone keeps the consequence of every button next to it", () => {
  const html = renderUserPage();

  assert.match(html, /<h3>Danger zone<\/h3>/);
  // The consequence of the rotation stands next to the button.
  assert.match(html, /Rotate token<\/button>\s*<span class="danger-action-note">Invalidates every link, config and installer issued so far/);
  // The consequence of the deletion next to its own button.
  assert.match(html, /Delete user<\/button>\s*<span class="danger-action-note">Deletes the account with its subscription, the devices and the issued tokens\./);
});
