import { getInfrastructureConfig } from "./infrastructure-config.js";
import { VPS_REGISTRY } from "./vps-registry.js";
const NETWORK = getInfrastructureConfig().networkMap;
// Live map of the home network: what runs where, and how the traffic flows.
//
// The page is for the owner: it shows the actual topology (router, panel
// host, Smart DNS gateway, Xray, the edges) with the live state of every
// piece, so the network stops being a black box.

import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { Resolver } from "node:dns/promises";

import { adminLayout, escapeHtml, page } from "./html.js";
import { readCachedRouterDesyncStatus } from "./router-desync.js";
import { openWrtLocalAddressDomains } from "./openwrt-smart-dns.js";
import { loadSmartDnsPolicy } from "./smart-dns-policy.js";
import { getEndpointHealth, listEndpoints } from "./repository.js";
import type { DbPool } from "./db.js";
import type { Endpoint } from "./types.js";

const execFileAsync = promisify(execFile);

/** SSH alias of the router in the panel host's ~/.ssh/config. */
function routerHost(): string {
  return process.env.VPN_PANEL_ROUTER_HOST || NETWORK.routerHost;
}

const ROUTER_SSH_OPTIONS = ["-o", "BatchMode=yes", "-o", "ConnectTimeout=10"];

export interface NetworkService {
  name: string;
  state: "running" | "stopped" | "absent" | "unknown";
  note: string;
}

export interface NetworkEdgeView {
  id: string;
  label: string;
  address: string;
  port: number | null;
  kind: string;
  enabled: boolean;
  latencyMs: number | null;
  speedMbps: number | null;
  exitIp: string | null;
  sites: { label: string; code: string; ms: number; ok: boolean }[];
  checkedAt: string | null;
}

export interface NetworkMapStatus {
  checkedAt: string;
  router: {
    reachable: boolean;
    address: string;
    wanAddress: string;
    services: NetworkService[];
    dns: {
      upstream: string;
      policyDomains: number | null;
      policyDomainList: string[];
      policyDomainTotal: number | null;
      policyMissingDomains: string[];
      scopeDomains: number | null;
      scopeAddresses: number | null;
    };
    desync: {
      running: boolean;
      pid: string | null;
      strategy: string | null;
      scopeDomains: string[];
      addresses: number | null;
      addressList: string[];
    };
  };
  server: {
    address: string;
    services: NetworkService[];
  };
  lanResolver: {
    address: string;
    host: string | null;
    state: "running" | "unknown";
  };
  dnsChecks: { name: string; viaSmartDns: string; viaPublic: string; meaning: string }[];
  edges: NetworkEdgeView[];
}

const ROUTER_PROBE = `echo "wan=$(ip -4 addr show wan 2>/dev/null | awk '/inet/{print $2}' | cut -d/ -f1 | head -n1)"
echo "dns_upstream=$(uci -q get dhcp.@dnsmasq[0].server 2>/dev/null || echo none)"
echo "policy=$(grep -c '^rebind-domain-ok' /etc/vpn-panel-dnsmasq.d/smart-dns.conf 2>/dev/null || echo 0)"
echo "policy_list=$(grep -oE 'rebind-domain-ok=/[^/]+/' /etc/vpn-panel-dnsmasq.d/smart-dns.conf 2>/dev/null | sed 's|rebind-domain-ok=/||; s|/$||' | tr '\n' ',')"
echo "scope_domains=$(grep -vc '^#' /opt/zapret/ipset/desync-domains.lst 2>/dev/null || echo 0)"
echo "scope_addresses=$(wc -l < /opt/zapret/ipset/blocked-sni.lst 2>/dev/null || echo 0)"
echo "nfqws=$(pidof nfqws 2>/dev/null || echo none)"
echo "strategy=$(grep -oE 'dpi-desync=[a-z0-9]+' /opt/zapret/config 2>/dev/null | head -n1 | cut -d= -f2)"
for s in dnsmasq haproxy xray; do
  if pidof "$s" >/dev/null 2>&1; then echo "svc_$s=running"; else echo "svc_$s=stopped"; fi
done`;

async function probeRouter(): Promise<Partial<NetworkMapStatus["router"]>> {
  try {
    const { stdout } = await execFileAsync(
      "ssh",
      [...ROUTER_SSH_OPTIONS, routerHost(), ROUTER_PROBE],
      { timeout: 20_000, maxBuffer: 1024 * 1024 },
    );
    const values = new Map<string, string>();
    for (const line of stdout.split("\n")) {
      const at = line.indexOf("=");
      if (at > 0) values.set(line.slice(0, at).trim(), line.slice(at + 1).trim());
    }
    const services: NetworkService[] = [];
    for (const [key, value] of values) {
      if (!key.startsWith("svc_")) continue;
      services.push({
        name: key.slice(4),
        state: value === "running" ? "running" : "stopped",
        note: "",
      });
    }
    const policyDomainList = (values.get("policy_list") ?? "")
      .split(",")
      .map((domain) => domain.trim())
      .filter(Boolean);
    const nfqws = values.get("nfqws");
    const number = (key: string): number | null => {
      const raw = values.get(key);
      const parsed = raw ? Number(raw) : NaN;
      return Number.isFinite(parsed) ? parsed : null;
    };
    return {
      reachable: true,
      wanAddress: values.get("wan") || "unknown",
      services,
      dns: {
        upstream: values.get("dns_upstream") || "unknown",
        policyDomains: number("policy"),
        policyDomainList,
        policyDomainTotal: null,
        policyMissingDomains: [],
        scopeDomains: number("scope_domains"),
        scopeAddresses: number("scope_addresses"),
      },
      desync: {
        running: Boolean(nfqws && nfqws !== "none"),
        pid: nfqws && nfqws !== "none" ? nfqws : null,
        strategy: values.get("strategy") || null,
        scopeDomains: [],
        addresses: number("scope_addresses"),
        addressList: [],
      },
    };
  } catch {
    return {
      reachable: false,
      address: NETWORK.routerAddress,
      wanAddress: "unknown",
      services: [],
      dns: { upstream: "unknown", policyDomains: null, policyDomainList: [], policyDomainTotal: null, policyMissingDomains: [], scopeDomains: null, scopeAddresses: null },
      desync: { running: false, pid: null, strategy: null, scopeDomains: [], addresses: null, addressList: [] },
    };
  }
}

async function unitState(unit: string, note: string): Promise<NetworkService> {
  try {
    const { stdout } = await execFileAsync("systemctl", ["is-active", unit], { timeout: 8000 });
    const state = stdout.trim();
    return { name: unit, state: state === "active" ? "running" : "stopped", note };
  } catch (error: unknown) {
    const out = (error as { stdout?: string }).stdout?.trim();
    const state = out ?? "unknown";
    return { name: unit, state: state === "active" ? "running" : state === "inactive" ? "stopped" : "unknown", note };
  }
}

async function resolveVia(server: string, name: string): Promise<string> {
  const resolver = new Resolver({ timeout: 3000, tries: 1 });
  resolver.setServers([server]);
  try {
    const addresses = await resolver.resolve4(name);
    return addresses.slice(0, 3).join(", ") || "no answer";
  } catch {
    return "no answer";
  }
}

/** The PTR of an address — the host name of the machine behind it. */
async function reverseName(address: string): Promise<string | null> {
  for (const server of ["127.0.0.53", "9.9.9.9"]) {
    const resolver = new Resolver({ timeout: 2000, tries: 1 });
    resolver.setServers([server]);
    try {
      const names = await resolver.reverse(address);
      if (names[0]) return names[0];
    } catch {
      // try the next resolver
    }
  }
  return null;
}

const DNS_CHECKS = NETWORK.dnsChecks;

export async function readNetworkMap(pool: DbPool): Promise<NetworkMapStatus> {
  const router = await probeRouter();
  const desync = await readCachedRouterDesyncStatus();
  const endpoints = await listEndpoints(pool);
  const health = await getEndpointHealth(pool);
  const healthById = new Map(health.map((entry) => [entry.endpoint_id, entry]));

  const services = await Promise.all(NETWORK.services.map((service) => unitState(service.unit, service.note)));

  // The LAN asks the resolver the router is configured with — that is the
  // one that decides what the clients get. Not the panel host's own copy.
  const upstream = router.dns?.upstream && /^\d+\.\d+\.\d+\.\d+$/.test(router.dns.upstream)
    ? router.dns.upstream
    : NETWORK.backupResolverAddress;
  const dnsChecks = await Promise.all(
    DNS_CHECKS.map(async (check) => ({
      name: check.name,
      meaning: check.meaning,
      viaSmartDns: await resolveVia(upstream, check.name),
      viaPublic: await resolveVia("9.9.9.9", check.name),
    })),
  );

  const edges: NetworkEdgeView[] = endpoints.map((endpoint: Endpoint) => {
    const entry = healthById.get(endpoint.id);
    return {
      id: endpoint.id,
      label: endpoint.label,
      address: endpoint.address,
      port: endpoint.port ?? null,
      kind: endpoint.kind,
      enabled: endpoint.enabled,
      latencyMs: entry?.latency_ms ?? null,
      speedMbps: entry?.speed_mbps ?? null,
      exitIp: entry?.exit_ip ?? null,
      sites: entry?.sites ?? [],
      checkedAt: entry?.checked_at ?? null,
    };
  });

  const scopeDomains = desync?.scopeConfig?.domains ?? router.desync?.scopeDomains ?? [];

  // The resolver the LAN really uses is the one the router forwards to.
  // Ask it directly: if it answers, the gateway is alive.
  const upstreamRaw = router.dns?.upstream ?? "";
  const resolverAddress = /^\d+\.\d+\.\d+\.\d+$/.test(upstreamRaw) ? upstreamRaw : NETWORK.resolverAddress;
  const resolverAnswer = await resolveVia(resolverAddress, "api.telegram.org");
  const resolverHost = resolverAnswer === "no answer" ? null : await reverseName(resolverAddress);

  // The panel policy is the master; the router carries a deployed copy of it.
  // Compare them, so a stale copy shows up instead of hiding.
  let policyDomainTotal: number | null = null;
  let policyMissingDomains: string[] = [];
  try {
    const policy = await loadSmartDnsPolicy();
    const policyDomains = openWrtLocalAddressDomains(policy);
    policyDomainTotal = policyDomains.length;
    const live = new Set(router.dns?.policyDomainList ?? []);
    policyMissingDomains = policyDomains.filter((domain) => !live.has(domain));
  } catch {
    // the deployed policy file is not readable — the live list is still shown
  }

  return {
    checkedAt: new Date().toISOString(),
    router: {
      reachable: router.reachable ?? false,
      address: NETWORK.routerAddress,
      wanAddress: router.wanAddress ?? "unknown",
      services: router.services ?? [],
      dns: {
        upstream: router.dns?.upstream ?? "unknown",
        policyDomains: router.dns?.policyDomains ?? null,
        policyDomainList: router.dns?.policyDomainList ?? [],
        policyDomainTotal,
        policyMissingDomains,
        scopeDomains: router.dns?.scopeDomains ?? null,
        scopeAddresses: router.dns?.scopeAddresses ?? null,
      },
      desync: {
        running: desync?.serviceRunning === true || router.desync?.running === true,
        pid: router.desync?.pid ?? null,
        strategy: router.desync?.strategy ?? null,
        scopeDomains,
        addresses: desync?.set?.count ?? router.desync?.addresses ?? null,
        addressList: desync?.set?.entries ?? [],
      },
    },
    server: { address: NETWORK.serverAddress, services },
    lanResolver: {
      address: resolverAddress,
      host: resolverHost,
      state: resolverAnswer === "no answer" ? "unknown" : "running",
    },
    dnsChecks,
    edges,
  };
}

const PATHS = NETWORK.paths;

type SvgState = "running" | "stopped" | "off" | "unknown";

function svgStateLabel(state: SvgState): string {
  if (state === "running") return "работает";
  if (state === "stopped") return "остановлено";
  if (state === "off") return "выключено";
  return "неизвестно";
}

function svgStateColor(state: SvgState): string {
  if (state === "running") return "var(--success)";
  if (state === "off") return "var(--warning)";
  return "var(--text-muted)";
}

/** A card in the topology drawing. */
function svgCard(opts: {
  x: number;
  y: number;
  w: number;
  h: number;
  title: string;
  subtitle?: string;
  note?: string;
  badge?: string;
  state?: SvgState;
  accent?: string;
  titleSize?: number;
  dashed?: boolean;
}): string {
  const titleSize = opts.titleSize ?? 13;
  const left = opts.state ? 30 : 16;
  return `<g>
    <rect x="${opts.x}" y="${opts.y}" width="${opts.w}" height="${opts.h}" rx="12" fill="var(--bg-elevated)" stroke="${opts.accent ?? "var(--border)"}" stroke-width="1"${opts.dashed ? ' stroke-dasharray="5 4"' : ""}/>
    ${opts.state ? `<circle cx="${opts.x + 17}" cy="${opts.y + 21}" r="5" fill="${svgStateColor(opts.state)}"/>` : ""}
    <text x="${opts.x + left}" y="${opts.y + 26}" fill="var(--text)" font-size="${titleSize}" font-weight="600">${escapeHtml(opts.title)}</text>
    ${opts.badge ? `<text x="${opts.x + opts.w - 15}" y="${opts.y + 25}" fill="var(--text-muted)" font-size="11" text-anchor="end">${escapeHtml(opts.badge)}</text>` : ""}
    ${opts.subtitle ? `<text x="${opts.x + left}" y="${opts.y + 46}" fill="var(--text-secondary)" font-size="11">${escapeHtml(opts.subtitle)}</text>` : ""}
    ${opts.state ? `<text x="${opts.x + opts.w - 15}" y="${opts.y + 45}" fill="var(--text-muted)" font-size="10.5" text-anchor="end">${escapeHtml(svgStateLabel(opts.state))}</text>` : ""}
    ${opts.note ? `<text x="${opts.x + 16}" y="${opts.y + 66}" fill="var(--text-muted)" font-size="10.5">${escapeHtml(opts.note)}</text>` : ""}
  </g>`;
}

function svgPill(opts: { x: number; y: number; w: number; title: string; subtitle?: string }): string {
  return `<g>
    <rect x="${opts.x}" y="${opts.y}" width="${opts.w}" height="52" rx="26" fill="var(--bg-elevated)" stroke="var(--border)"/>
    <text x="${opts.x + opts.w / 2}" y="${opts.y + 23}" fill="var(--text)" font-size="12.5" font-weight="600" text-anchor="middle">${escapeHtml(opts.title)}</text>
    ${opts.subtitle ? `<text x="${opts.x + opts.w / 2}" y="${opts.y + 39}" fill="var(--text-muted)" font-size="10.5" text-anchor="middle">${escapeHtml(opts.subtitle)}</text>` : ""}
  </g>`;
}

function svgArrow(x1: number, y1: number, x2: number, y2: number): string {
  return `<line x1="${x1}" y1="${y1}" x2="${x2}" y2="${y2}" stroke="var(--border-light)" stroke-width="1.5" marker-end="url(#arrow)"/>`;
}

/** A dashed route that bends — used for the branch that leaves the router. */
function svgRoute(points: string[]): string {
  const [first, ...rest] = points;
  const path = rest.map((point) => `L ${point}`).join(" ");
  return `<path d="M ${first} ${path}" fill="none" stroke="var(--border-light)" stroke-width="1.5" stroke-dasharray="6 5" marker-end="url(#arrow)"/>`;
}

function svgLabel(x: number, y: number, text: string, anchor = "start", size = 11, color = "var(--text-secondary)"): string {
  return `<text x="${x}" y="${y}" fill="${color}" font-size="${size}" text-anchor="${anchor}">${escapeHtml(text)}</text>`;
}

/** A clickable line inside the drawing: it opens the list it points at. */
function svgLink(opts: {
  x: number;
  y: number;
  text: string;
  target: string;
  anchor?: string;
  size?: number;
  color?: string;
}): string {
  return `<a href="#${opts.target}" onclick="document.getElementById('${opts.target}').open=true"><text x="${opts.x}" y="${opts.y}" fill="${opts.color ?? "var(--text-secondary)"}" font-size="${opts.size ?? 11}" text-anchor="${opts.anchor ?? "start"}" style="cursor:pointer;text-decoration:underline">${escapeHtml(opts.text)}</text></a>`;
}

/**
 * The topology drawing: a real diagram, not a text block.
 *
 * The LAN path is the one the router actually runs: the router answers DNS
 * and hands the fake IP to the LAN, then DNATs that IP to the HAOS add-on,
 * which serves both the resolver and the SNI gateway. the panel host holds the
 * panel, the public DNS and the relay entries — it is not on the LAN path.
 */
function topologySvg(status: NetworkMapStatus): string {
  const router = status.router;
  const stateOf = (name: string): SvgState => {
    const found = router.services.find((service) => service.name === name);
    if (!found) return "unknown";
    if (found.state === "running") return "running";
    if (found.state === "stopped") return "stopped";
    return "unknown";
  };
  const serverState = (unit: string): SvgState => {
    const found = status.server.services.find((service) => service.name === unit);
    if (!found) return "unknown";
    if (found.state === "running") return "running";
    if (found.state === "stopped") return "stopped";
    return "unknown";
  };
  const desyncState: SvgState = router.desync.running ? "running" : "off";
  const resolver = status.lanResolver;
  const resolverIsHaos = (resolver.host ?? "").startsWith("homeassistant");
  const scopeNote = router.desync.addresses
    ? `${router.desync.strategy ?? "деск"} · ${router.desync.addresses} адресов`
    : "область не прочитана";
  const haosName = resolverIsHaos ? `HAOS ${resolver.address}` : `РЕЗОЛВЕР ${resolver.address}`;
  const haosSub = resolverIsHaos ? "Home Assistant OS · аддон transparent-smart-edge" : "узел резолвера";

  return `<svg viewBox="0 0 1100 900" style="width:100%;height:auto;display:block" role="img" aria-label="Схема домашней сети" font-family="inherit">
  <defs>
    <marker id="arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
      <path d="M 0 0 L 10 5 L 0 10 z" fill="var(--border-light)"/>
    </marker>
  </defs>

  ${svgPill({ x: 60, y: 16, w: 190, title: "Mac", subtitle: "фейк-IP → HAOS" })}
  ${svgPill({ x: 265, y: 16, w: 190, title: "Телефон", subtitle: "свой xray-туннель" })}
  ${svgPill({ x: 470, y: 16, w: 190, title: "Смарт-ТВ", subtitle: "фейк-IP → HAOS" })}

  ${svgArrow(360, 68, 360, 104)}
  ${svgLabel(372, 84, `DNS → ${router.address}:53`)}
  ${svgLink({
    x: 372, y: 99,
    text: `фейк-IP 203.0.113.1 для ${router.dns.policyDomains ?? "—"} доменов политики`,
    target: "policy-domains",
    size: 10.5,
    color: "var(--text-muted)",
  })}

  <rect x="40" y="110" width="580" height="170" rx="14" fill="var(--bg-surface)" stroke="var(--border)"/>
  ${svgLabel(64, 136, `РОУТЕР ${router.address} — OpenWrt`, "start", 14, "var(--text)")}
  ${svgLabel(604, 136, `WAN ${router.wanAddress}`, "end", 11, "var(--text-muted)")}
  ${svgCard({
    x: 64, y: 152, w: 250, h: 110,
    title: "dnsmasq",
    subtitle: "DNS для LAN",
    note: `форвардит запросы на ${resolver.address}`,
    state: stateOf("dnsmasq"),
  })}
  ${svgCard({
    x: 330, y: 152, w: 250, h: 110,
    title: "zapret · nfqws",
    subtitle: "деск DPI",
    state: desyncState,
  })}
  ${svgLink({
    x: 346, y: 218,
    text: scopeNote,
    target: "scope-addresses",
    size: 10.5,
    color: "var(--text-muted)",
  })}

  ${svgArrow(330, 280, 330, 296)}
  ${svgLabel(342, 294, `DNS и переадресация → ${resolver.address}`, "start", 10.5, "var(--text-muted)")}

  <rect x="40" y="300" width="580" height="190" rx="14" fill="var(--bg-surface)" stroke="var(--border)"/>
  ${svgLabel(64, 326, haosName, "start", 14, "var(--text)")}
  ${svgLabel(604, 326, haosSub, "end", 10.5, "var(--text-muted)")}
  ${svgCard({
    x: 64, y: 342, w: 255, h: 110,
    title: "Smart DNS :53",
    subtitle: "отдаёт фейк-IP 203.0.113.1",
    note: resolver.host ?? resolver.address,
    state: resolver.state,
  })}
  ${svgCard({
    x: 335, y: 342, w: 255, h: 110,
    title: "sing-box :443",
    subtitle: "LAN-шлюз по SNI",
    note: "1.13.14 · выбирает выход",
    state: resolver.state,
  })}

  <rect x="650" y="110" width="410" height="380" rx="14" fill="var(--bg-surface)" stroke="var(--border)"/>
  ${svgLabel(670, 136, `${NETWORK.serverLabel} ${status.server.address}`, "start", 14, "var(--text)")}
  ${svgLabel(1040, 136, "узел флота · LAN", "end", 11, "var(--text-muted)")}
  ${svgCard({
    x: 670, y: 152, w: 180, h: 110,
    title: "Панель",
    subtitle: "админка, деск",
    note: NETWORK.panelDisplayUrl,
    state: serverState("autovpnallowip.service"),
  })}
  ${svgCard({
    x: 860, y: 152, w: 180, h: 110,
    title: "публичный DNS",
    subtitle: "DoH / DoT",
    note: NETWORK.publicDnsHost,
  })}
  ${svgCard({
    x: 670, y: 268, w: 180, h: 110,
    title: "xray-bypass",
    subtitle: "резерв",
    note: `${NETWORK.bypassAddress}:443 · резервный путь`,
    state: serverState("xray-bypass.service"),
  })}
  ${svgCard({
    x: 860, y: 268, w: 180, h: 110,
    title: "mtproto + релеи",
    subtitle: "Telegram, вход",
    note: "публичный вход панели",
    state: serverState("xray-ru-relays.service"),
  })}
  ${svgLabel(670, 420, `Резервный резолвер: ${NETWORK.backupResolverAddress}:53`, "start", 10.5, "var(--text-muted)")}

  ${svgArrow(330, 490, 330, 526)}
  ${svgLabel(342, 512, "трафик уходит через домашний канал", "start", 10.5, "var(--text-muted)")}

  <rect x="40" y="530" width="580" height="66" rx="12" fill="var(--warning-bg)" stroke="var(--warning)" stroke-dasharray="6 4"/>
  ${svgLabel(60, 560, "DPI ПРОВАЙДЕРА — на домашнем канале: читает домен в TLS, если домен видно наружу", "start", 12, "var(--text)")}
  ${svgLabel(60, 580, "Доступность маршрута определяется актуальными проверками ниже", "start", 11, "var(--text-muted)")}

  ${svgArrow(180, 596, 180, 622)}
  ${svgArrow(330, 596, 330, 622)}
  ${svgArrow(480, 596, 480, 622)}

  ${VPS_REGISTRY.map((edge, index) => svgCard({
    x: 40 + index * (580 / Math.max(1, VPS_REGISTRY.length)), y: 626,
    w: Math.min(180, 580 / Math.max(1, VPS_REGISTRY.length) - 12), h: 94,
    title: edge.label,
    subtitle: edge.id,
    note: edge.publicIp,
    state: "unknown",
  })).join("")}

  ${svgArrow(180, 720, 180, 746)}
  ${svgArrow(330, 720, 330, 746)}
  ${svgArrow(480, 720, 480, 746)}

  <rect x="40" y="750" width="580" height="52" rx="12" fill="var(--bg-elevated)" stroke="var(--border)"/>
  ${svgLabel(60, 782, "РЕАЛЬНЫЕ САЙТЫ — YouTube, Telegram, Facebook. Дальше DPI уже нет", "start", 12, "var(--text-secondary)")}

  ${svgRoute(["40,262", "16,262", "16,856", "36,856"])}
  <rect x="40" y="830" width="580" height="52" rx="12" fill="var(--bg-elevated)" stroke="var(--border)" stroke-dasharray="5 4"/>
  ${svgLabel(60, 862, "ПРЯМОЙ ИНТЕРНЕТ (мимо панели) — его чинит деск на роутере (Discord)", "start", 12, "var(--text-secondary)")}
</svg>`;
}

/** The same graph as Mermaid source, for the docs or any markdown renderer. */
function mermaidSource(status: NetworkMapStatus): string {
  const label = (value: string): string => JSON.stringify(value.replace(/[\r\n]/g, " "));
  const rows = [
    "flowchart TD",
    '  DEV["Устройства"]',
    "  RTR[" + label("Роутер " + status.router.address) + "]",
    "  DNS[" + label("DNS и шлюз " + status.lanResolver.address) + "]",
    "  SRV[" + label(NETWORK.serverLabel + " " + status.server.address) + "]",
    '  SITE["Сайты"]',
    "  DEV --> RTR",
    "  RTR --> DNS",
    "  RTR --> SRV",
  ];
  for (const [index, edge] of VPS_REGISTRY.entries()) {
    rows.push("  EDGE" + index + "[" + label(edge.label + " " + edge.publicIp) + "]");
    rows.push("  DNS --> EDGE" + index, "  EDGE" + index + " --> SITE");
  }
  return rows.join("\n");
}

function serviceRow(service: NetworkService): string {
  const tag =
    service.state === "running"
      ? '<span class="tag tag-success">работает</span>'
      : service.state === "stopped"
        ? '<span class="tag">остановлено</span>'
        : `<span class="tag">${escapeHtml(service.state)}</span>`;
  return `<tr><td><code>${escapeHtml(service.name)}</code></td><td>${tag}</td><td style="color:var(--text-muted)">${escapeHtml(service.note)}</td></tr>`;
}

export function networkMapPage(status: NetworkMapStatus): string {
  const routerServices = status.router.services.map(serviceRow).join("\n");
  const serverServices = status.server.services.map(serviceRow).join("\n");
  const dnsRows = status.dnsChecks
    .map(
      (check) =>
        `<tr><td><code>${escapeHtml(check.name)}</code></td><td>${escapeHtml(check.viaSmartDns)}</td><td>${escapeHtml(check.viaPublic)}</td><td style="color:var(--text-muted)">${escapeHtml(check.meaning)}</td></tr>`,
    )
    .join("\n");
  const edgeRows = status.edges
    .map(
      (edge) =>
        `<tr><td>${escapeHtml(edge.label)}<div style="color:var(--text-muted);font-size:12px">${escapeHtml(edge.kind)}${edge.port ? `:${edge.port}` : ""}</div></td><td><code>${escapeHtml(edge.address)}</code></td><td>${edge.enabled ? '<span class="tag tag-success">включён</span>' : '<span class="tag">выключен</span>'}</td><td>${edge.latencyMs ?? "—"}</td><td>${edge.exitIp ?? "—"}</td><td>${edge.sites.length ? edge.sites.map((site) => `${escapeHtml(site.code)} ${site.ok ? "ок" : "сбой"}`).join(", ") : "—"}</td></tr>`,
    )
    .join("\n");
  const scopeList = status.router.desync.scopeDomains.length
    ? status.router.desync.scopeDomains.map((domain) => `<code>${escapeHtml(domain)}</code>`).join(", ")
    : "пока не прочитано";

  const chip = (value: string): string =>
    `<code style="background:var(--bg-elevated);border:1px solid var(--border);border-radius:6px;padding:2px 6px;font-size:12px">${escapeHtml(value)}</code>`;
  const scopeAddressChips = status.router.desync.addressList.length
    ? status.router.desync.addressList.map(chip).join("")
    : `<span style="color:var(--text-muted);font-size:13px">список не прочитан — роутер недоступен или статус деска ещё не собран</span>`;
  const policyDomainChips = status.router.dns.policyDomainList.length
    ? status.router.dns.policyDomainList.map(chip).join("")
    : `<span style="color:var(--text-muted);font-size:13px">список не прочитан — роутер недоступен</span>`;
  const policyNote = status.router.dns.policyMissingDomains.length
    ? `<p style="margin-top:12px;font-size:12px;color:var(--warning)">В политике панели этих доменов ${status.router.dns.policyMissingDomains.length} — на роутере их нет: ${status.router.dns.policyMissingDomains.map((domain) => `<code>${escapeHtml(domain)}</code>`).join(", ")}. Политика на роутере отстаёт: watchdog'и DNS на роутере выключены.</p>`
    : status.router.dns.policyDomainTotal !== null
      ? `<p style="margin-top:12px;font-size:12px;color:var(--text-muted)">Политика панели: ${status.router.dns.policyDomainTotal} доменов — на роутере развёрнуты все.</p>`
      : "";

  return page(
    "Bez VPN — Карта сети",
    adminLayout(
      "/admin/network",
      `<div class="stats-row">
        <div class="stat-card">
          <div class="stat-label">Роутер</div>
          <div class="stat-value ${status.router.reachable ? "green" : "red"}">${status.router.reachable ? "онлайн" : "не в сети"}</div>
          <div class="stat-hint">${escapeHtml(status.router.address)} · WAN ${escapeHtml(status.router.wanAddress)}</div>
        </div>
        <div class="stat-card">
          <div class="stat-label">Деск DPI</div>
          <div class="stat-value ${status.router.desync.running ? "green" : ""}">${status.router.desync.running ? "включён" : "выключен"}</div>
          <div class="stat-hint"><a class="stat-hint-link" href="#scope-addresses" onclick="document.getElementById('scope-addresses').open=true">${status.router.desync.addresses ?? "—"} адресов в области — показать</a></div>
        </div>
        <div class="stat-card">
          <div class="stat-label">Политика DNS</div>
          <div class="stat-value blue"><a class="stat-hint-link" href="#policy-domains" onclick="document.getElementById('policy-domains').open=true">${status.router.dns.policyDomains ?? "—"}</a></div>
          <div class="stat-hint">доменов отдаются с фейк-IP — <a class="stat-hint-link" href="#policy-domains" onclick="document.getElementById('policy-domains').open=true">показать список</a></div>
        </div>
        <div class="stat-card">
          <div class="stat-label">Точки выхода</div>
          <div class="stat-value purple">${status.edges.length}</div>
          <div class="stat-hint">релеи и VPS флота</div>
        </div>
      </div>

      <details class="card" id="scope-addresses" style="margin-top:12px">
        <summary style="cursor:pointer;font-weight:600">Область деска — ${status.router.desync.addresses ?? "—"} адресов в наборе zapret на роутере</summary>
        <div style="margin-top:12px;display:flex;flex-wrap:wrap;gap:6px">
          ${scopeAddressChips}
        </div>
        <p style="margin-top:12px;font-size:12px;color:var(--text-muted)">Это ровно те адреса, что сейчас в наборе на роутере. Домены области: ${scopeList}</p>
      </details>

      <details class="card" id="policy-domains" style="margin-top:12px">
        <summary style="cursor:pointer;font-weight:600">Политика DNS — ${status.router.dns.policyDomains ?? "—"} доменов отдаются с фейк-IP 203.0.113.1</summary>
        <div style="margin-top:12px;display:flex;flex-wrap:wrap;gap:6px">
          ${policyDomainChips}
        </div>
        ${policyNote}
      </details>

      <article class="card" style="margin-top:16px">
        <div class="card-header"><h3>Схема сети</h3><span class="tag tag-info">проверено ${escapeHtml(status.checkedAt.slice(0, 19).replace("T", " "))}</span></div>
        ${topologySvg(status)}
        <details style="margin-top:14px">
          <summary style="cursor:pointer;color:var(--text-secondary);font-size:13px">Тот же граф в Mermaid (для документов и любого md-рендерера)</summary>
          <pre style="margin-top:10px;overflow-x:auto;font-size:12px">${escapeHtml(mermaidSource(status))}</pre>
        </details>
      </article>

      <article class="card" style="margin-top:16px">
        <div class="card-header"><h3>Пути трафика</h3></div>
        <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:14px">
          ${PATHS.map(
            (path) => `<div style="border:1px solid var(--border);border-radius:10px;padding:14px">
              <div style="font-weight:600;margin-bottom:8px">${escapeHtml(path.title)}</div>
              <ol style="margin:0;padding-left:18px;font-size:13px;color:var(--text-muted);line-height:1.6">
                ${path.steps.map((step) => `<li>${escapeHtml(step)}</li>`).join("")}
              </ol>
            </div>`,
          ).join("\n")}
        </div>
      </article>

      <div class="two-col" style="margin-top:16px">
        <article class="card">
          <div class="card-header"><h3>Роутер ${escapeHtml(status.router.address)}</h3></div>
          <table style="width:100%;font-size:13px">
            <tbody>
              ${routerServices}
              <tr><td><code>dns upstream</code></td><td colspan="2" style="color:var(--text-muted)">${escapeHtml(status.router.dns.upstream)}</td></tr>
              <tr><td><code>область деска</code></td><td colspan="2">${scopeList}</td></tr>
            </tbody>
          </table>
        </article>

        <article class="card">
          <div class="card-header"><h3>${escapeHtml(NETWORK.serverLabel)} ${escapeHtml(status.server.address)}</h3></div>
          <table style="width:100%;font-size:13px">
            <tbody>${serverServices}</tbody>
          </table>
        </article>
      </div>

      <article class="card" style="margin-top:16px">
        <div class="card-header"><h3>Как отвечает DNS</h3><span class="tag tag-info">резолвер ${escapeHtml(status.lanResolver.address)}${status.lanResolver.host ? ` (${escapeHtml(status.lanResolver.host)})` : ""}</span></div>
        <table style="width:100%;font-size:13px">
          <thead><tr><th align="left">Домен</th><th align="left">через Smart DNS</th><th align="left">через публичный DNS</th><th align="left">что это значит</th></tr></thead>
          <tbody>${dnsRows}</tbody>
        </table>
      </article>

      <article class="card" style="margin-top:16px">
        <div class="card-header"><h3>Точки выхода и VPS</h3></div>
        <table style="width:100%;font-size:13px">
          <thead><tr><th align="left">VPS</th><th align="left">Адрес</th><th align="left">Состояние</th><th align="left">Латентность</th><th align="left">Exit IP</th><th align="left">Сайты</th></tr></thead>
          <tbody>${edgeRows}</tbody>
        </table>
      </article>

      <article class="card" style="margin-top:16px">
        <div class="card-header"><h3>Что такое каждая часть</h3></div>
        <div style="font-size:13px;line-height:1.7;color:var(--text-muted)">
          <p><strong>Smart DNS</strong> — резолвер ${escapeHtml(status.lanResolver.address)}. Он применяет политику панели. Резервный резолвер: ${escapeHtml(NETWORK.backupResolverAddress)}; публичный DNS: ${escapeHtml(NETWORK.publicDnsHost)}.</p>
          <p><strong>Фейк-IP</strong> — 203.0.113.1. Зарезервированный адрес, который в интернет не уходит: он только говорит сети «этот домен наш». Настоящее соединение делает Xray — он знает и реальный адрес, и реальный SNI.</p>
          <p><strong>LAN-шлюз</strong> — выбранный транспортный узел. Он применяет маршруты панели. Резервный адрес: ${escapeHtml(NETWORK.bypassAddress)}.</p>
          <p><strong>VPS</strong> — настроенные удалённые серверы. Список, адреса и роли задаются в конфигурации инфраструктуры.</p>
          <p><strong>Деск</strong> — часть zapret/nfqws на роутере. Делает рукопожатие нечитаемым для DPI провайдера, но только для адресов из области, а область измерена, а не угадана.</p>
          <p><strong>DPI</strong> — анализ трафика провайдером. Результат конкретного маршрута определяется актуальными проверками выше.</p>
        </div>
      </article>`,
    ),
  );
}
