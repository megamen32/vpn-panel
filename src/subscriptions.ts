import { getInfrastructureConfig } from "./infrastructure-config.js";
import { Buffer } from "node:buffer";
import { isIP } from "node:net";
import { URLSearchParams } from "node:url";
import type { DbPool } from "./db.js";
import type { Endpoint } from "./types.js";
import type { SecureConfig } from "./secure-config.js";
import type { SmartDnsPolicy } from "./smart-dns-policy.js";
import { OPENAI_US_LAN_POLICY } from "./openai-lan-policy.js";
import { bezGroupRoutePresets } from "./bez-group-presets.js";
import { embeddedBezPublication, bezPublicationSchema, type BezPublication, type BezGroup } from "./bez-recommended-policy.js";
import { clientRoutingPolicyFromSmartDns, xrayDomains } from "./client-routing-policy.js";
import { BEZ_CONTROL_DIRECT_CIDRS, compileVpnRoutingRules, migrateLegacySmartDnsPolicyToRoutingRules } from "./routing-rules.js";
import { ruDomainRules, ruGeoUrl } from "./ru-geo.js";
import { pickGreeting, renderGreeting } from "./greetings.js";
import type { VpnTestEndpointScore } from "./vpn-test-telemetry.js";
import { getVpnTestEndpointScores } from "./vpn-test-telemetry.js";
import { getEndpointHealth, type EndpointHealth } from "./repository.js";
import { endpointOrder, isSubscriptionEndpoint, isUserFacingEndpoint, mobileRelayEndpointOrder } from "./secure-config.js";

export type LinkSlot = {
  id: string;
  label: string;
  available: boolean;
  url: string | null;
  reason: string | null;
};

export type ClientBundle = {
  accountId: string;
  clientId: string;
  displayName: string;
  login: string;
  xrayUuid: string;
  token: string;
  endpoints: Endpoint[];
};

export type MacosXrayMode = "smart" | "all" | "ru";

export type EndpointQuality = {
  endpointId: string;
  observations: number;
  reliability: number | null;
  latencyMs: number | null;
  mbps: number | null;
  source?: string;
};

export const PUBLIC_ENDPOINT_MIN_SCORE = 50;

/**
 * Ranking penalty for transports carried over QUIC.
 *
 * Hysteria2 often measures fastest, so the score alone puts a UDP node first
 * and every client with automatic selection starts there. QUIC fails
 * differently: on a network that answers a latency probe and then throttles
 * UDP, the client shows a connected tunnel and no traffic, which reads as a
 * dead VPN rather than a degraded one. Paying a small, fixed cost keeps the
 * fastest transport available without making it the default a phone lands on.
 */
const QUIC_RANKING_PENALTY = 2;

function rankingScore(endpoint: Endpoint, score: number | null): number | null {
  if (score == null) return null;
  return endpoint.kind === "hysteria2" ? score - QUIC_RANKING_PENALTY : score;
}
const PUBLIC_ENDPOINT_MIN_OBSERVATIONS = 20;

/** Historical fleet target; availability is now protected separately per exit. */
export const MIN_PUBLISHED_ENDPOINTS = 3;

/** Explicit operator override only. An outage must never silently publish all. */
export function publishAllEndpoints(_gatedCount?: number): boolean {
  return process.env.VPN_PANEL_PUBLISH_ALL_ENDPOINTS === "true";
}

const FRESH_HEALTH_MS = 75 * 60_000;
const RECENT_PROVEN_MS = 24 * 60 * 60_000;

/** Shared tunnel verdict for subscription filtering and UI health indicators. */
export function endpointHealthStatus(
  row: EndpointHealth | undefined,
  now = Date.now(),
  freshnessMs = FRESH_HEALTH_MS,
): boolean | null {
  if (!row || !Number.isFinite(Date.parse(row.checked_at))) return null;
  const age = now - Date.parse(row.checked_at);
  if (age < 0 || age > freshnessMs) return null;
  const total = row.pass_count + row.fail_count;
  return total >= 3 && row.pass_count >= 2 && row.pass_count / total >= 0.7;
}

const MACOS_DIRECT_ENDPOINT_ORDER = getInfrastructureConfig().catalog.macosDirectEndpointOrder;

const MACOS_RELAY_FALLBACK_ORDER = getInfrastructureConfig().catalog.macosRelayFallbackOrder;

const MACOS_IP_BY_HOST: Record<string, string> = getInfrastructureConfig().macosIpByHost;

// The special-purpose ranges that are never routable through the tunnel.
// The macOS profile and the Clash profile both send them to the direct
// line, so both keep one list.
export const PRIVATE_CIDRS = [
  "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
  "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16",
  "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
  "::1/128", "fc00::/7", "fe80::/10", "ff00::/8",
];

const MACOS_ALWAYS_PROXY_DOMAINS = ["cline.bot", "api.cline.bot"] as const;

// User-selected exceptions: Google Search and Google's public DNS use the local line.
// Keep these above AI, SmartDNS and default proxy rules in every Xray profile.
const GOOGLE_DIRECT_DOMAIN_RULES = ["domain:google.com", "domain:google.ru"] as const;
const GOOGLE_DIRECT_IP_RULES = ["8.8.8.8"] as const;


export function stringConfig(endpoint: Endpoint, key: string): string | undefined {
  const value = endpoint.config?.[key];
  return typeof value === "string" && value ? value : undefined;
}

export function queryConfig(endpoint: Endpoint): Record<string, string> {
  const query = endpoint.config?.query;
  if (!query || typeof query !== "object" || Array.isArray(query)) {
    return {};
  }
  return Object.fromEntries(
    Object.entries(query).filter((entry): entry is [string, string] => typeof entry[1] === "string"),
  );
}

/** Fragmentation is supported by Happ; legacy noises URI parsing breaks Xray in Happ 5.3. */
const DEFAULT_FRAGMENT = "1-10,5-20,tlshello";

export interface VlessLinkOptions {
  fingerprint?: string;
  nameSuffix?: string;
}

export function vlessLink(endpoint: Endpoint, uuid: string, secure: SecureConfig, opts?: VlessLinkOptions): string | null {
  if (!endpoint.enabled) {
    return null;
  }

  const defaults = secure.defaults;
  const params = new URLSearchParams(queryConfig(endpoint));
  const kind = endpoint.kind || "vless-reality";
  if (kind === "hysteria2") {
    const hy2 = new URLSearchParams({ sni: stringConfig(endpoint, "sni") || params.get("sni") || endpoint.address });
    return `hysteria2://${encodeURIComponent(uuid)}@${endpoint.address}:${endpoint.port}/?${hy2.toString()}#${encodeURIComponent(endpoint.label || endpoint.id)}`;
  }
  const isReality = kind === "vless-reality";

  if (isReality) {
    const publicKey = stringConfig(endpoint, "public_key");
    const shortId = stringConfig(endpoint, "short_id");
    if (!publicKey || !shortId) {
      return null;
    }
    params.set("flow", stringConfig(endpoint, "flow") || defaults.flow);
    params.set("security", "reality");
    params.set("encryption", "none");
    params.set("type", "tcp");
    params.set("sni", stringConfig(endpoint, "sni") || defaults.sni);
    params.set("sid", shortId);
    params.set("fp", opts?.fingerprint || stringConfig(endpoint, "fingerprint") || defaults.fingerprint);
    params.set("pbk", publicKey);
    params.set("headerType", "none");

    const fragment = stringConfig(endpoint, "fragment") || defaults.fragment || DEFAULT_FRAGMENT;
    params.set("fragment", fragment);
    // Happ 5.3 translates the documented legacy noises tuple into rand: "rand",
    // which fails Xray's integer-range parser before the connection starts.
    params.delete("noises");
  } else {
    params.set("encryption", params.get("encryption") || "none");
    if (!params.get("type")) {
      return null;
    }
    // Apply fingerprint override for non-Reality TLS endpoints
    if (opts?.fingerprint) {
      params.set("fp", opts.fingerprint);
    }
  }

  const iconName = endpointIconName(endpoint) + (opts?.nameSuffix || "");
  return `vless://${uuid}@${endpoint.address}:${endpoint.port}?${params.toString()}#${encodeURIComponent(iconName)}`;
}

export function linkSlots(bundle: ClientBundle, secure: SecureConfig): LinkSlot[] {
  const byId = new Map(bundle.endpoints.map((endpoint) => [endpoint.id, endpoint]));
  const productIds = [
    ...endpointOrder,
    ...bundle.endpoints
      .filter((endpoint) => isPublicCatalogEndpoint(endpoint) && !endpointOrder.includes(endpoint.id as typeof endpointOrder[number]))
      .sort((left, right) => left.sort_order - right.sort_order || left.id.localeCompare(right.id))
      .map((endpoint) => endpoint.id),
  ];
  return productIds.map((id) => {
    const endpoint = byId.get(id);
    if (!endpoint) {
      return { id, label: id, available: false, url: null, reason: "not assigned" };
    }
    const url = vlessLink(endpoint, bundle.xrayUuid, secure);
    if (!url) {
      return {
        id,
        label: endpoint.label,
        available: false,
        url: null,
        reason: endpoint.enabled ? "not configured" : "disabled",
      };
    }
    return { id, label: endpoint.label, available: true, url, reason: null };
  });
}


// Client-side VPN whitelist (policy 2026-08-16): like the local SmartDNS
// profile, the VPN carries only the OpenAI, Telegram, and WhatsApp families;
// every other destination — above all any Russian one — is strictly direct.
const HAPP_PROXY_SITES: string[] = [
  // OpenAI family (workos hosts the auth flow)
  "openai.com",
  "chatgpt.com",
  "oaistatic.com",
  "oaiusercontent.com",
  "oaistatsig.com",
  "openaimerge.com",
  "workos.com",
  "workoscdn.com",
  "openrouter.ai",
  "github.com",
  "githubcopilot.com",
  "githubassets.com",
  "githubusercontent.com",
  "default.exp-tas.com",
  "discord.com",
  "discord.gg",
  "discordapp.com",
  "discordapp.net",
  "facebook.com",
  "facebook.net",
  "fb.com",
  "fbcdn.net",
  "youtube.com",
  "youtu.be",
  "googlevideo.com",
  // Telegram family
  "telegram.org",
  "telegram.me",
  "t.me",
  "tdesktop.com",
  "telesco.pe",
  "telegra.ph",
  // WhatsApp family
  "whatsapp.com",
  "whatsapp.net",
  "wa.me",
];

// Official Telegram DC ranges (core.telegram.org/resources/cidr.txt). Telegram
// apps connect to hardcoded DC IPs, so domain rules alone miss most traffic.
// The compact russia-only geoip has no telegram category, hence literal CIDRs.
const HAPP_PROXY_IP: string[] = [
  "91.108.56.0/22",
  "91.108.4.0/22",
  "91.108.8.0/22",
  "91.108.16.0/22",
  "91.108.12.0/22",
  "91.108.20.0/22",
  "91.105.192.0/23",
  "149.154.160.0/20",
  "185.76.151.0/24",
  "2001:67c:4e8::/48",
  "2001:b28:f23c::/48",
  "2001:b28:f23d::/48",
  "2001:b28:f23f::/48",
  "2a0a:f280::/32",
];

export function happRoutingLink(policy?: SmartDnsPolicy, publicBaseUrl?: string): string {
  const vpnRules = policy ? compileVpnRoutingRules(policy.rules ?? migrateLegacySmartDnsPolicyToRoutingRules(policy)) : [];
  const directSites = vpnRules.filter((rule) => rule.through[0] === "direct").flatMap((rule) => rule.domain);
  const directIp = vpnRules.filter((rule) => rule.through[0] === "direct").flatMap((rule) => rule.ip);
  const proxySites = vpnRules.filter((rule) => rule.through[0] !== "direct").flatMap((rule) => rule.domain);
  const proxyIp = vpnRules.filter((rule) => rule.through[0] !== "direct").flatMap((rule) => rule.ip);
  // The panel serves the RU-only geo pair itself: the phone cannot always
  // reach GitHub, and the pair it serves carries the full Russian category.
  const geoipUrl = publicBaseUrl ? ruGeoUrl(publicBaseUrl, "geoip.dat") : "https://github.com/golukon/russia-only-geoip/releases/latest/download/geoip.dat";
  const geositeUrl = publicBaseUrl ? ruGeoUrl(publicBaseUrl, "geosite.dat") : "https://github.com/golukon/russia-only-geosite/releases/latest/download/geosite.dat";
  const routing = {
    Name: "Relay-managed routing",
    // Everything that is not Russian goes through the VPN; the Russian
    // domains and addresses below are the only direct exceptions.
    GlobalProxy: "true",
    RemoteDNSType: "DoH",
    RemoteDNSDomain: "https://dns.google/dns-query",
    RemoteDNSIP: "8.8.8.8",
    DomesticDNSType: "DoU",
    DomesticDNSDomain: "77.88.8.8",
    DomesticDNSIP: "77.88.8.8",
    Geoipurl: geoipUrl,
    Geositeurl: geositeUrl,
    LastUpdated: "",
    DnsHosts: {
      "dns.google": "8.8.8.8",
      "cloudflare-dns.com": "1.1.1.1",
    },
    // The exact panel host stays direct so subscriptions can refresh while a tunnel is active.
    DirectSites: policy
      ? [...new Set([...directSites, "geosite:category-ru"])]
      : [new URL(publicBaseUrl || getInfrastructureConfig().app.publicBaseUrl).hostname, "geosite:category-ru"],
    DirectIp: policy
      ? [...new Set([...directIp, "geoip:ru"])]
      : ["geoip:private", "geoip:ru"],
    ProxySites: policy ? proxySites : HAPP_PROXY_SITES,
    ProxyIp: policy ? proxyIp : HAPP_PROXY_IP,
    // The compact RU-only geosite intentionally omits category-ads-all. Ad
    // blocking belongs in a dedicated DNS/filtering layer, not this routing DB.
    BlockSites: [],
    BlockIp: [],
    DomainStrategy: "IPIfNonMatch",
    FakeDNS: "false"
  };
  const encoded = Buffer.from(JSON.stringify(routing), "utf8").toString("base64");
  return `happ://routing/onadd/${encoded}`;
}

/** Display name for a subscription entry, keeping the region flag convention. */
export function endpointIconName(endpoint: Endpoint): string {
  const raw = endpoint.label || endpoint.id;
  if (endpoint.id === "de-direct" || endpoint.id.startsWith("de-")) return `\u{1F1E9}\u{1F1EA} ${raw}`;
  if (endpoint.id.startsWith("ru-")) return `\u{1F1F7}\u{1F1FA} ${raw}`;
  if (endpoint.id.startsWith("us-")) return `\u{1F1FA}\u{1F1F8} ${raw}`;
  if (endpoint.id.startsWith("fi-")) return `\u{1F1EB}\u{1F1EE} ${raw}`;
  return raw;
}

/** Canonical plain-subscription display name; routing IDs remain opaque. */
export function subscriptionDisplayName(endpoint: Endpoint): string {
  const name = endpointIconName(endpoint);
  return endpoint.kind === "hysteria2" && !/hysteria2/i.test(name) ? name + " (Hysteria2)" : name;
}

/**
 * Convert one Hysteria2 endpoint into a hy2:// subscription link.
 *
 * The credential is the client UUID, not a separate password: the fleet-wide
 * Hysteria2 deploy script pushes every enabled client's xray_uuid as the
 * inbound `auth`, so one UUID covers both the VLESS and the Hysteria2 exits.
 */
export function hysteria2Link(endpoint: Endpoint, uuid: string): string | null {
  if (!endpoint.enabled) return null;
  const sni = stringConfig(endpoint, "sni") || queryConfig(endpoint).sni || endpoint.address;
  const params = new URLSearchParams();
  params.set("sni", sni);
  params.set("insecure", "0");
  const obfs = stringConfig(endpoint, "obfs");
  if (obfs) {
    params.set("obfs", obfs);
    const obfsPassword = stringConfig(endpoint, "obfs_password");
    if (obfsPassword) params.set("obfs-password", obfsPassword);
  }
  const name = subscriptionDisplayName(endpoint);
  return `hy2://${uuid}@${endpoint.address}:${endpoint.port}?${params.toString()}#${encodeURIComponent(name)}`;
}

/** Generate all VLESS links for an endpoint. */
function allEndpointLinks(endpoint: Endpoint, uuid: string, secure: SecureConfig): string[] {
  if (!endpoint.enabled) return [];
  if (endpoint.kind === "hysteria2") {
    const hy2 = hysteria2Link(endpoint, uuid);
    return hy2 ? [hy2] : [];
  }
  const link = vlessLink(endpoint, uuid, secure);
  return link ? [link] : [];
}

/** A public product can be declared by data, so a new regional exit needs no UI code. */
export function isPublicCatalogEndpoint(endpoint: Endpoint): boolean {
  return isUserFacingEndpoint(endpoint.id) || endpoint.config.public_catalog === true;
}

/**
 * A relay entry address can carry several countries. Prefer an explicit VPS
 * identity; legacy regional ids are retained until their catalog is annotated.
 */
export function endpointExitGroup(endpoint: Endpoint): string {
  const explicit = stringConfig(endpoint, "exit_vps_id")?.trim();
  if (explicit) return `vps:${explicit}`;
  const region = /^(?:(?:smart|full)-)?([a-z]{2})-/.exec(endpoint.id)?.[1];
  return region ? `region:${region}` : `address:${endpoint.address.toLowerCase()}`;
}

/** Recognize catalog-declared and legacy relay entries. */
function isAutomaticRelayEndpoint(endpoint: Endpoint): boolean {
  return endpoint.config?.relay_entry === true
    || /^(smart|full)-(de|us)-relay$/.test(endpoint.id)
    || endpoint.id === "fi-helsinki-relay";
}

function isAutomaticEndpoint(endpoint: Endpoint): boolean {
  return endpoint.enabled && endpoint.config.public_catalog !== false
    && (isAutomaticRelayEndpoint(endpoint) || (endpoint.kind === "hysteria2" && isPublicCatalogEndpoint(endpoint)));
}

/** Default Happ AUTO candidates: prefer Hysteria2 over the degraded VLESS relays. */
function isHysteria2AutomaticEndpoint(endpoint: Endpoint): boolean {
  return endpoint.enabled
    && endpoint.kind === "hysteria2"
    && endpoint.config.public_catalog !== false
    && isPublicCatalogEndpoint(endpoint);
}

function isSmartRelayEndpoint(endpoint: Endpoint): boolean {
  return endpoint.config?.public_catalog !== false
    && /^smart-[a-z]{2}-relay(?:-mobile)?$/.test(endpoint.id);
}

/**
 * Keep healthy routes and at least the best configured route to every exit.
 * A retained reserve is availability, not a successful health verdict.
 */
export function orderPublicSubscriptionEndpoints(
  endpoints: Endpoint[],
  scores: readonly VpnTestEndpointScore[],
  health: readonly EndpointHealth[] = [],
  now = Date.now(),
): Endpoint[] {
  const scoreById = new Map(scores.map((score) => [score.endpointId, score]));
  const enabled = endpoints.filter((endpoint) => endpoint.enabled);
  const catalog = enabled
    .filter((endpoint) => isSubscriptionEndpoint(endpoint.id) || isPublicCatalogEndpoint(endpoint));
  const healthById = new Map(health.map((item) => [item.endpoint_id, item]));
  // Three fresh failed tunnel probes with no success quarantine this route
  // in public subscriptions. It stays in the database for later recovery.
  const confirmedDown = (endpoint: Endpoint): boolean => {
    const row = healthById.get(endpoint.id);
    if (!row || row.pass_count !== 0 || row.fail_count < 3) return false;
    const age = now - Date.parse(row.checked_at);
    return Number.isFinite(age) && age >= 0 && age <= FRESH_HEALTH_MS;
  };
  const availableCatalog = catalog.filter((endpoint) => !confirmedDown(endpoint));
  const gated = availableCatalog.filter((endpoint) => {
    const score = scoreById.get(endpoint.id);
    return !score
      || score.effectiveObservations < PUBLIC_ENDPOINT_MIN_OBSERVATIONS
      || score.score == null
      || score.score >= PUBLIC_ENDPOINT_MIN_SCORE;
  });
  const ageOf = (row: EndpointHealth | undefined): number => {
    const age = row ? now - Date.parse(row.checked_at) : NaN;
    return Number.isFinite(age) && age >= 0 ? age : Infinity;
  };
  const recentHealth = (endpoint: Endpoint): EndpointHealth | undefined => {
    const row = healthById.get(endpoint.id);
    return ageOf(row) <= RECENT_PROVEN_MS ? row : undefined;
  };
  const verified = availableCatalog.filter((endpoint) => endpointHealthStatus(healthById.get(endpoint.id), now) === true);
  const recentlyChecked = availableCatalog.filter((endpoint) => ageOf(healthById.get(endpoint.id)) <= FRESH_HEALTH_MS);
  const recentFallback = availableCatalog.filter((endpoint) => endpointHealthStatus(healthById.get(endpoint.id), now, RECENT_PROVEN_MS) === true);
  const evidenceTier = (endpoint: Endpoint): number => {
    const row = recentHealth(endpoint);
    if (endpointHealthStatus(row, now) === true) return 5;
    // Incomplete or imperfect observations still make a better reserve than
    // zero successful tunnels. High latency alone never removes an exit.
    if (row && row.pass_count > 0) return ageOf(row) <= FRESH_HEALTH_MS ? 4 : 3;
    if (row && row.fail_count > 0 && ageOf(row) <= FRESH_HEALTH_MS) return 0;
    return 1; // no current evidence, not a fabricated failure
  };
  const compareScore = (left: Endpoint, right: Endpoint): number => {
    const leftScore = scoreById.get(left.id);
    const rightScore = scoreById.get(right.id);
    const leftRank = rankingScore(left, leftScore?.score ?? null);
    const rightRank = rankingScore(right, rightScore?.score ?? null);
    if (leftRank != null && rightRank != null && leftRank !== rightRank) return rightRank - leftRank;
    if (leftScore && rightScore && leftRank == null && rightRank != null) return 1;
    if (leftScore && rightScore && leftRank != null && rightRank == null) return -1;
    if (leftScore && rightScore && leftScore.telegramMedianMs !== rightScore.telegramMedianMs) {
      return (leftScore.telegramMedianMs ?? Number.MAX_SAFE_INTEGER) - (rightScore.telegramMedianMs ?? Number.MAX_SAFE_INTEGER);
    }
    if (leftScore && !rightScore) return -1;
    if (!leftScore && rightScore) return 1;
    return left.sort_order - right.sort_order || left.id.localeCompare(right.id);
  };
  const compareReserve = (left: Endpoint, right: Endpoint): number => {
    const tier = evidenceTier(right) - evidenceTier(left);
    if (tier) return tier;
    const l = recentHealth(left), r = recentHealth(right);
    if (l && r && l.pass_count > 0 && r.pass_count > 0) {
      const reliability = r.pass_count / (r.pass_count + r.fail_count) - l.pass_count / (l.pass_count + l.fail_count);
      if (reliability) return reliability;
      const samples = r.pass_count - l.pass_count;
      if (samples) return samples;
      const latency = (l.latency_ms ?? Infinity) - (r.latency_ms ?? Infinity);
      if (Number.isFinite(latency) && latency) return latency;
      if (l.latency_ms != null && r.latency_ms == null) return -1;
      if (l.latency_ms == null && r.latency_ms != null) return 1;
    }
    return compareScore(left, right);
  };
  const override = publishAllEndpoints(gated.length);
  const selected = override ? [...enabled]
    : verified.length ? [...verified]
    : recentlyChecked.length ? []
    : recentFallback.length ? [...recentFallback]
    : [...gated];
  const retainedSmartIds = new Set<string>();

  if (!override) {
    const retainEachExit = (candidates: Endpoint[], represented: Endpoint[]): void => {
      const groups = new Map<string, Endpoint[]>();
      for (const endpoint of candidates) {
        const key = endpointExitGroup(endpoint);
        groups.set(key, [...(groups.get(key) ?? []), endpoint]);
      }
      const covered = new Set(represented.map(endpointExitGroup));
      for (const [key, group] of groups) {
        if (!covered.has(key)) selected.push(group.slice().sort(compareReserve)[0]);
      }
    };
    retainEachExit(availableCatalog, selected);
    // A healthy direct route does not represent the same exit in relay-only
    // AUTO. Retain a relay separately so its downstream filter cannot lose US.
    retainEachExit(availableCatalog.filter(isAutomaticRelayEndpoint), selected.filter(isAutomaticRelayEndpoint));
    // Full and Smart have different direct-routing rules. Keep a public Smart
    // choice even when a healthier Full route already represents the same exit.
    const beforeSmart = selected.length;
    retainEachExit(availableCatalog.filter(isSmartRelayEndpoint), selected.filter(isSmartRelayEndpoint));
    for (const endpoint of selected.slice(beforeSmart)) retainedSmartIds.add(endpoint.id);
  }
  // An owner pin is additive: it must not replace the best automatic reserve.
  const automaticIds = new Set(selected.map((endpoint) => endpoint.id));
  selected.push(...availableCatalog.filter((endpoint) =>
    endpoint.config?.subscription_pinned === true && !automaticIds.has(endpoint.id)));
  return selected.sort((left, right) => {
    const healthy = Number(endpointHealthStatus(healthById.get(right.id), now) === true)
      - Number(endpointHealthStatus(healthById.get(left.id), now) === true);
    const manual = Number(!automaticIds.has(left.id)) - Number(!automaticIds.has(right.id));
    // Visibility must not promote a degraded Smart choice above the better
    // reserve that the existing health policy already selected.
    const retainedSmart = Number(retainedSmartIds.has(left.id)) - Number(retainedSmartIds.has(right.id));
    return healthy || manual || retainedSmart || compareScore(left, right);
  });
}

/** Existing per-account All / Working mode. All retains every enabled
 * assigned profile, with tested and fast routes sorted above unknown/failed.
 * Working keeps only freshly verified routes; when none is verified (prober
 * stale or a broad outage) it falls back to the All order instead of
 * publishing an empty subscription that would disconnect every client. */
export function orderAccountSubscriptionEndpoints(
  endpoints: Endpoint[],
  scores: readonly VpnTestEndpointScore[],
  health: readonly EndpointHealth[],
  scope: "all" | "working" = "all",
  now = Date.now(),
): Endpoint[] {
  const scoresById = new Map(scores.map((item) => [item.endpointId, item]));
  const healthById = new Map(health.map((item) => [item.endpoint_id, item]));
  const fresh = (row: EndpointHealth | undefined): boolean => {
    if (!row) return false;
    const age = now - Date.parse(row.checked_at);
    return Number.isFinite(age) && age >= 0 && age <= FRESH_HEALTH_MS;
  };
  const tier = (ep: Endpoint): number => {
    const row = healthById.get(ep.id);
    if (endpointHealthStatus(row, now) === true) return 5;
    if (fresh(row) && row && row.pass_count > 0 && row.pass_count >= row.fail_count) return 4;
    const score = scoresById.get(ep.id);
    if (score && score.effectiveObservations >= PUBLIC_ENDPOINT_MIN_OBSERVATIONS
      && score.score !== null && score.score >= PUBLIC_ENDPOINT_MIN_SCORE) return 3;
    if (row && row.pass_count > 0) return 2;
    if (fresh(row) && row && row.fail_count >= 3) return 0;
    if (score && score.effectiveObservations >= PUBLIC_ENDPOINT_MIN_OBSERVATIONS
      && score.score !== null && score.score < PUBLIC_ENDPOINT_MIN_SCORE) return 0;
    return 1;
  };
  // Filter before sorting: the comparator is not a total order, so the
  // verified run must be sorted on its own exactly as before.
  const verified = scope === "working"
    ? endpoints.filter((ep) => ep.enabled && endpointHealthStatus(healthById.get(ep.id), now) === true)
    : [];
  const visible = verified.length ? verified : endpoints.filter((ep) => ep.enabled);
  return visible.sort((a, b) => {
    const quality = tier(b) - tier(a);
    if (quality) return quality;
    const aScore = scoresById.get(a.id);
    const bScore = scoresById.get(b.id);
    const aValue = rankingScore(a, aScore?.score ?? null);
    const bValue = rankingScore(b, bScore?.score ?? null);
    if (aValue !== null && bValue !== null && aValue !== bValue) return bValue - aValue;
    const aHealth = healthById.get(a.id);
    const bHealth = healthById.get(b.id);
    if (aHealth && bHealth) {
      const aRate = aHealth.pass_count / Math.max(1, aHealth.pass_count + aHealth.fail_count);
      const bRate = bHealth.pass_count / Math.max(1, bHealth.pass_count + bHealth.fail_count);
      if (aRate !== bRate) return bRate - aRate;
    }
    if (aValue !== null && bValue === null) return -1;
    if (bValue !== null && aValue === null) return 1;
    const aLatency = aHealth?.latency_ms ?? Infinity;
    const bLatency = bHealth?.latency_ms ?? Infinity;
    return aLatency - bLatency || a.sort_order - b.sort_order || a.id.localeCompare(b.id);
  });
}

/**
 * Render the bundle that the publication policy already selected.
 *
 * `orderPublicSubscriptionEndpoints` is the single place that decides which
 * endpoints a client sees (catalog curation, the measured-health gate and the
 * per-exit reserve). Re-applying curation here would silently
 * narrow a publish-all bundle back to the curated list, which is exactly the
 * "only five of twenty-five" symptom, so this helper only drops disabled rows
 * and preserves the score-derived order.
 */
export function orderedSubscriptionEndpoints(endpoints: Endpoint[]): Endpoint[] {
  return endpoints.filter((endpoint) => endpoint.enabled);
}

export function plainSubscription(bundle: ClientBundle, secure: SecureConfig): string {
  const links: string[] = [];

  for (const endpoint of orderedSubscriptionEndpoints(bundle.endpoints)) {
    links.push(...allEndpointLinks(endpoint, bundle.xrayUuid, secure));
  }

  return links.join("\n").concat("\n");
}

export function v2raySubscription(bundle: ClientBundle, secure: SecureConfig): string {
  return Buffer.from(plainSubscription(bundle, secure), "utf8").toString("base64");
}

function realityOutbound(endpoint: Endpoint, uuid: string, secure: SecureConfig): Record<string, unknown> | null {
  if (endpoint.kind !== "vless-reality" || !endpoint.enabled) {
    return null;
  }
  const publicKey = stringConfig(endpoint, "public_key");
  const shortId = stringConfig(endpoint, "short_id");
  if (!publicKey || !shortId) {
    return null;
  }
  return {
    type: "vless",
    tag: endpoint.id,
    server: endpoint.address,
    server_port: endpoint.port,
    uuid,
    flow: stringConfig(endpoint, "flow") || secure.defaults.flow,
    tls: {
      enabled: true,
      server_name: stringConfig(endpoint, "sni") || secure.defaults.sni,
      reality: { enabled: true, public_key: publicKey, short_id: shortId },
      utls: { enabled: true, fingerprint: stringConfig(endpoint, "fingerprint") || secure.defaults.fingerprint },
    },
  };
}

function singBoxTransport(endpoint: Endpoint, query: Record<string, string>, secure: SecureConfig): Record<string, unknown> | null {
  const kind = endpoint.kind;
  if (kind === "vless-reality") return null; // handled by realityOutbound

  const transport = query.type;
  if (transport !== "ws" && transport !== "httpupgrade") return null;

  const tls: Record<string, unknown> = {
    enabled: true,
    server_name: query.sni || secure.defaults.sni,
    utls: { enabled: true, fingerprint: query.fp || secure.defaults.fingerprint },
  };

  if (transport === "ws") {
    return {
      type: "vless",
      tag: endpoint.id,
      server: endpoint.address,
      server_port: endpoint.port,
      uuid: "", // placeholder, caller fills
      tls,
      transport: {
        type: "ws",
        path: query.path || "/",
        headers: query.host ? { Host: query.host } : undefined,
      },
    };
  }

  if (transport === "httpupgrade") {
    return {
      type: "vless",
      tag: endpoint.id,
      server: endpoint.address,
      server_port: endpoint.port,
      uuid: "", // placeholder, caller fills
      tls,
      transport: {
        type: "httpupgrade",
        host: query.host || endpoint.address,
        path: query.path || "/",
      },
    };
  }

  return null;
}

/** Convert one enabled catalog endpoint into its sing-box VLESS outbound. */
export function singBoxOutboundFromEndpoint(endpoint: Endpoint, uuid: string, secure: SecureConfig): Record<string, unknown> | null {
  if (!endpoint.enabled) return null;
  if (endpoint.kind === "hysteria2") {
    return { type: "hysteria2", tag: endpoint.id, server: endpoint.address, server_port: endpoint.port,
      password: uuid, tls: { enabled: true, server_name: stringConfig(endpoint, "sni") || queryConfig(endpoint).sni || endpoint.address } };
  }

  // Reality endpoints (existing logic)
  if (endpoint.kind === "vless-reality") {
    return realityOutbound(endpoint, uuid, secure);
  }

  // WS and HTTPUpgrade endpoints
  const query = queryConfig(endpoint);
  const base = singBoxTransport(endpoint, query, secure);
  if (!base) return null;
  base.uuid = uuid;
  return base;
}

/** Routing modes of the sing-box client profile. */
export type SingBoxMode = "all" | "ru";

/** Options of the sing-box client profile. */
export type SingBoxSubscriptionOptions = {
  /**
   * "all" tunnels every destination through the VPN, "ru" keeps Russian
   * destinations on the direct line and tunnels everything else. The default
   * is "ru": the same default the Clash and Xray formats carry, so a client
   * that switches the format of its subscription does not silently change
   * the routing policy.
   */
  mode?: SingBoxMode;
  /** Public base URL of the panel, used to address the RU rule sets. */
  publicBaseUrl?: string;
};

/**
 * The remote rule sets of the "everything except Russia" sing-box profile.
 *
 * Xray embeds the Russian domains into the config and selects the Russian
 * addresses with a `geoip:ru` code, both of which need the client's own geo
 * databases. sing-box 1.12 removed the legacy `geosite`/`geoip` rule fields
 * and 1.13 dropped them outright, so the same intent is expressed as a remote
 * rule set in the source format: plain JSON, readable by the client without
 * the sing-box compiler that produces the binary .srs form.
 *
 * The files are served by the panel itself, because a client on a censored
 * network cannot necessarily reach the upstream sources, and the download has
 * to survive the tunnel not being up yet: sing-box fetches rule sets during
 * route init with FastFail, so a failed download aborts routing init instead
 * of degrading. That is also why the download detour is "direct" — a rule set
 * fetched through the proxy it is supposed to configure is a startup loop.
 */
function singBoxRuRuleSets(publicBaseUrl: string): Array<Record<string, unknown>> {
  return [
    {
      type: "remote",
      tag: "geosite-ru",
      format: "source",
      url: ruGeoUrl(publicBaseUrl, "singbox-ru-domains.json"),
      download_detour: "direct",
      update_interval: "24h",
    },
    {
      type: "remote",
      tag: "geoip-ru",
      format: "source",
      url: ruGeoUrl(publicBaseUrl, "singbox-ru-ips.json"),
      download_detour: "direct",
      update_interval: "24h",
    },
  ];
}

export function singBoxSubscription(
  bundle: ClientBundle,
  secure: SecureConfig,
  options: SingBoxSubscriptionOptions = {},
): Record<string, unknown> {
  const mode = options.mode ?? "ru";
  const publicBaseUrl = options.publicBaseUrl ?? "";
  const outbounds = orderedSubscriptionEndpoints(bundle.endpoints)
    .map((endpoint) => singBoxOutboundFromEndpoint(endpoint, bundle.xrayUuid, secure))
    .filter((outbound): outbound is Record<string, unknown> => outbound !== null);
  const tags = outbounds.map((outbound) => String(outbound.tag));
  const autoIds = new Set(bundle.endpoints.filter(isAutomaticEndpoint).map((endpoint) => endpoint.id));
  const autoTags = tags.filter((tag) => autoIds.has(tag));
  if (!tags.length) {
    throw new Error("client has no sing-box compatible endpoints");
  }
  if (mode === "ru" && !publicBaseUrl) {
    // Without the panel's own address there is nowhere to fetch the rule
    // sets from, and a rule set that cannot be downloaded stops the client
    // from routing at all. Failing loudly beats shipping a config that
    // loads and then carries nothing.
    throw new Error("the RU sing-box mode needs the public base URL of the panel");
  }

  const ruMode = mode === "ru";

  return {
    log: { level: "info" },
    dns: {
      servers: [
        { type: "local", tag: "local" },
        { type: "https", tag: "remote", server: "1.1.1.1", detour: "proxy" },
        // Bootstrap resolution for the outbound servers must not depend on
        // the tunnel: the CDN fallbacks are addressed by name, and resolving
        // them through the proxy means the proxy has to be up before it can
        // be dialled. The result is a client that lists three servers and
        // cannot connect to any of them.
        { type: "https", tag: "bootstrap", server: "1.1.1.1", path: "/dns-query" },
      ],
      // Local resolution stays for private ranges, which cannot be answered by a
      // public resolver. Everything public resolves through the tunnel, because
      // a direct lookup is exactly what a network that censors DNS blocks.
      // ip_is_private is a DNS-rule field; ip_accept_private is a route-rule
      // field that sing-box rejects here, and a strict parse turns that into a
      // config that refuses to load.
      rules: [
        { ip_is_private: true, server: "local" },
        // IPv4 only. A phone on a network without native IPv6 gets an AAAA
        // record back, dials it, and the direct line cannot reach it: the
        // request dies with "network is unreachable" instead of falling back
        // to the A record. Answering with A alone removes the trap at the
        // source for every client that honours this DNS section.
        { server: "remote", strategy: "ipv4_only" },
      ],
      final: "remote",
    },
    inbounds: [{ type: "mixed", tag: "mixed-in", listen: "127.0.0.1", listen_port: 2080 }],
    outbounds: [
      { type: "selector", tag: "proxy", outbounds: autoTags.length ? ["auto", ...tags] : tags, default: autoTags.length ? "auto" : tags[0] },
      ...(autoTags.length ? [{ type: "urltest", tag: "auto", outbounds: autoTags, url: "https://www.gstatic.com/generate_204", interval: "30s", tolerance: 50 }] : []),
      ...outbounds,
      { type: "direct", tag: "direct" },
      { type: "block", tag: "block" },
    ],
    route: {
      // sing-box 1.12 requires an explicit resolver for outbound dial
      // domains; without it the config refuses to load on current cores and
      // needs a deprecated-behaviour escape hatch even on 1.13.
      // The strategy repeats the rule above: the resolver for the addresses
      // of the nodes bypasses the DNS router, so the ipv4_only rule would
      // not touch the answer for a node that is addressed by a name.
      default_domain_resolver: { server: "bootstrap", strategy: "ipv4_only" },
      // In "all" mode there is no remote rule set. sing-box downloads declared
      // rule sets during route init with FastFail, so a network that cannot
      // reach the download host fails to initialise routing at all rather
      // than degrading: a tunnel that is up and carrying nothing. A
      // subscription that works has to be self-contained, and in this mode
      // none of these rules needed the set anyway.
      ...(ruMode ? { rule_set: singBoxRuRuleSets(publicBaseUrl) } : {}),
      rules: [
        { ip_is_private: true, outbound: "direct" },
        // The Russian exception: the domain list and the Russian address
        // ranges stay on the direct line, everything else falls through to
        // the proxy below.
        ...(ruMode
          ? [
            { rule_set: "geosite-ru", outbound: "direct" },
            { rule_set: "geoip-ru", outbound: "direct" },
          ]
          : []),
      ],
      final: "proxy",
      auto_detect_interface: true,
    },
  };
}

function uniqueSorted(values: string[]): string[] {
  return [...new Set(values)].sort();
}

/** Build the password-protected macOS profile: SmartDNS families use VPN, everything else is direct. */
export function macosSingBoxSubscription(
  bundle: ClientBundle,
  secure: SecureConfig,
  policy: SmartDnsPolicy,
): Record<string, unknown> {
  // The macOS profile replaces the route and the DNS section of the mobile
  // profile, so it takes the self-contained mode and fetches no rule set.
  const config = singBoxSubscription(bundle, secure, { mode: "all" });
  const proxy = (config.outbounds as Array<Record<string, unknown>>).find((outbound) => outbound.tag === "proxy");
  if (!proxy) throw new Error("sing-box subscription has no proxy selector");

  const vpnRules = compileVpnRoutingRules(policy.rules ?? migrateLegacySmartDnsPolicyToRoutingRules(policy));
  const domainsFor = (target: "direct" | "proxy") => vpnRules
    .filter((rule) => (target === "direct") === (rule.through[0] === "direct"))
    .flatMap((rule) => rule.domain);
  const policyProxyDomains = uniqueSorted(domainsFor("proxy").filter((domain) => domain.startsWith("domain:")).map((domain) => domain.slice("domain:".length)));
  const policyProxyExactDomains = uniqueSorted(domainsFor("proxy").filter((domain) => domain.startsWith("full:")).map((domain) => domain.slice("full:".length)));
  const directSuffixes = uniqueSorted(domainsFor("direct").filter((domain) => domain.startsWith("domain:")).map((domain) => domain.slice("domain:".length)));
  const directDomains = uniqueSorted(domainsFor("direct").filter((domain) => domain.startsWith("full:")).map((domain) => domain.slice("full:".length)));
  const proxyTags = Array.isArray(proxy.outbounds) ? proxy.outbounds.map(String) : [];
  proxy.default = proxyTags.includes("de-httpupgrade") ? "de-httpupgrade" : proxyTags[0];

  config.dns = {
    // Bootstrap DNS must stay direct: resolving vpn2 through the not-yet-started
    // proxy creates a startup loop on a fresh client installation.
    servers: [
      { type: "local", tag: "local" },
      { type: "https", tag: "remote", server: "1.1.1.1", path: "/dns-query" },
    ],
    rules: [],
    final: "remote",
  };
  config.inbounds = [{ type: "mixed", tag: "mixed-in", listen: "127.0.0.1", listen_port: 2080 }];
  config.route = {
    rules: [
      { ip_is_private: true, outbound: "direct" },
      { domain_suffix: policyProxyDomains, outbound: "proxy" },
      { domain: policyProxyExactDomains, outbound: "proxy" },
      { domain_suffix: directSuffixes, outbound: "direct" },
      { domain: directDomains, outbound: "direct" },
    ],
    final: "direct",
    default_domain_resolver: "local",
    auto_detect_interface: true,
  };
  return config;
}

function xrayOutbound(endpoint: Endpoint, uuid: string, secure: SecureConfig): Record<string, unknown> | null {
  if (!endpoint.enabled) {
    return null;
  }
  const query = queryConfig(endpoint);
  switch (endpoint.kind) {
    case "hysteria2":
      return {
        tag: endpoint.id,
        protocol: "hysteria",
        settings: { version: 2, address: endpoint.address, port: endpoint.port },
        streamSettings: {
          network: "hysteria", security: "tls",
          tlsSettings: { serverName: stringConfig(endpoint, "sni") || query.sni || endpoint.address },
          hysteriaSettings: { version: 2, auth: uuid },
        },
      };
    case "vless-reality": {
      const publicKey = stringConfig(endpoint, "public_key") || query.pbk;
      const shortId = stringConfig(endpoint, "short_id") || query.sid;
      if (!publicKey || !shortId) {
        return null;
      }
      return {
        tag: endpoint.id,
        protocol: "vless",
        settings: {
          vnext: [
            {
              address: endpoint.address,
              port: endpoint.port,
              users: [{ id: uuid, encryption: "none", flow: stringConfig(endpoint, "flow") || query.flow || secure.defaults.flow }],
            },
          ],
        },
        streamSettings: {
          network: "tcp",
          security: "reality",
          realitySettings: {
            serverName: stringConfig(endpoint, "sni") || query.sni || secure.defaults.sni,
            fingerprint: stringConfig(endpoint, "fingerprint") || query.fp || secure.defaults.fingerprint,
            publicKey,
            shortId,
          },
        },
      };
    }
    case "vless-ws":
    case "vless-xhttp":
    case "vless-httpupgrade":
    case "vless-grpc": {
      const transport = query.type || "tcp";
      return {
        tag: endpoint.id,
        protocol: "vless",
        settings: {
          vnext: [
            {
              address: endpoint.address,
              port: endpoint.port,
              users: [{ id: uuid, encryption: "none" }],
            },
          ],
        },
        streamSettings: xrayStreamSettings(transport, query),
      };
    }
    default:
      return null;
  }
}

function xrayStreamSettings(transport: string, query: Record<string, string>): Record<string, unknown> {
  const tlsSettings: Record<string, unknown> = {};
  if (query.sni) tlsSettings.serverName = query.sni;
  if (query.fp) tlsSettings.fingerprint = query.fp;
  if (query.alpn) tlsSettings.alpn = [query.alpn];

  const base: Record<string, unknown> = {
    network: transport,
    security: query.security || "tls",
  };
  if (query.security !== "none") {
    base.tlsSettings = tlsSettings;
  }

  switch (transport) {
    case "ws":
      // WS requires HTTP/1.1 ALPN; without it, TLS may negotiate HTTP/2
      // which breaks the WebSocket upgrade through nginx
      if (!tlsSettings.alpn) tlsSettings.alpn = ["http/1.1"];
      base.wsSettings = {
        path: query.path || "/",
        ...(query.host ? { host: query.host } : {}),
      };
      break;
    case "xhttp": {
      const xhttp: Record<string, unknown> = {
        path: query.path || "/",
        host: query.host || undefined,
        mode: query.mode || "auto",
      };
      if (query.h2 !== undefined) {
        xhttp.h2 = query.h2 === "true" || query.h2 === "1";
      } else {
        xhttp.h2 = false;
      }
      base.xhttpSettings = xhttp;
      break;
    }
    case "httpupgrade":
      base.httpupgradeSettings = {
        path: query.path || "/",
        host: query.host || undefined,
      };
      break;
    case "grpc":
      base.grpcSettings = {
        serviceName: query.serviceName || "",
      };
      break;
  }
  return base;
}

export function xrayClientSubscription(
  bundle: ClientBundle,
  secure: SecureConfig,
  options: { includeEveryAssignedEndpoint?: boolean } = {},
): Record<string, unknown> {
  // The public bundle is a product list, so it is filtered down to what is
  // sold. The diagnostic bundle exists to measure everything assigned, and
  // re-filtering it here would hide exactly the endpoints whose health cannot
  // be established, leaving their verdicts frozen instead of observed.
  const selected = options.includeEveryAssignedEndpoint
    ? bundle.endpoints.filter((endpoint) => endpoint.enabled)
    : orderedSubscriptionEndpoints(bundle.endpoints);
  const outbounds = selected
    .map((endpoint) => xrayOutbound(endpoint, bundle.xrayUuid, secure))
    .filter((outbound): outbound is Record<string, unknown> => outbound !== null);
  if (!outbounds.length) {
    throw new Error("client has no Xray compatible endpoints");
  }
  const tags = outbounds.map((outbound) => String(outbound.tag));
  // Pinning tcp,udp to outbounds[0] made a seventeen-server bundle a single-server
  // config: whichever endpoint happened to sort first took every byte, and on a
  // censored mobile network that one endpoint being an unusable UDP transport
  // looks exactly like a dead VPN. Balance on measured reachability instead, and
  // fall back to the most broadly supported transport when nothing probes well.
  const fallbackTag = tags.find((tag) => tag.includes("relay")) ?? tags[0];
  const rules: Record<string, unknown>[] = [
    { type: "field", ip: ["geoip:private"], outboundTag: "direct" },
    { type: "field", domain: [...GOOGLE_DIRECT_DOMAIN_RULES], outboundTag: "direct" },
    { type: "field", ip: [...GOOGLE_DIRECT_IP_RULES], outboundTag: "direct" },
  ];
  // Russian traffic stays on the direct line, everything else goes through
  // the VPN. The domain list is embedded rather than selected with a
  // `geosite:` code, so the config still starts on clients whose own geo
  // databases do not carry the Russian category.
  const ruDomains = ruDomainRules();
  if (ruDomains.length) {
    rules.push({ type: "field", domain: ruDomains, outboundTag: "direct" });
  }
  rules.push({ type: "field", ip: ["geoip:ru"], outboundTag: "direct" });
  rules.push({ type: "field", network: "tcp,udp", balancerTag: "bez-all" });

  return {
    log: { loglevel: "warning" },
    inbounds: [
      { tag: "socks-in", port: 10808, listen: "127.0.0.1", protocol: "socks", settings: { auth: "noauth", udp: true } },
      { tag: "http-in", port: 10809, listen: "127.0.0.1", protocol: "http" },
    ],
    outbounds: [...outbounds, { tag: "direct", protocol: "freedom" }, { tag: "block", protocol: "blackhole" }],
    observatory: {
      subjectSelector: tags,
      probeUrl: "https://www.gstatic.com/generate_204",
      probeInterval: "10m",
      enableConcurrency: true,
    },
    routing: {
      domainStrategy: secure.defaults.domain_strategy,
      rules,
      balancers: [{ tag: "bez-all", selector: tags, fallbackTag, strategy: { type: "leastPing" } }],
    },
  };
}

function macosDomainRules(policy: SmartDnsPolicy, target: "direct" | "vpn2" | "vusa", route: "direct" | "proxy"): Record<string, unknown>[] {
  const rules = compileVpnRoutingRules(policy.rules ?? migrateLegacySmartDnsPolicyToRoutingRules(policy)).filter((rule) => rule.through[0] === target);
  return rules.flatMap((rule) => {
    const fields: Record<string, unknown> = { type: "field", outboundTag: route };
    if (rule.domain.length) fields.domain = rule.domain;
    if (rule.ip.length) fields.ip = rule.ip;
    return (rule.domain.length || rule.ip.length) ? [fields] : [];
  });
}

function macosEndpoints(bundle: ClientBundle, secure: SecureConfig): Record<string, unknown>[] {
  const byId = new Map(bundle.endpoints.map((endpoint) => [endpoint.id, endpoint]));
  // Preferred macOS order first, then every remaining entitled endpoint in the
  // subscription order. The local allow-list used to be the whole set, which
  // silently dropped the Helsinki relays and the mobile relay twins.
  const orderedIds = [
    ...MACOS_DIRECT_ENDPOINT_ORDER,
    ...MACOS_RELAY_FALLBACK_ORDER,
    ...bundle.endpoints.map((endpoint) => endpoint.id),
  ];
  const seen = new Set<string>();
  return orderedIds
    .map((id) => byId.get(id))
    .filter((endpoint): endpoint is Endpoint => endpoint !== undefined)
    .filter((endpoint) => (seen.has(endpoint.id) ? false : (seen.add(endpoint.id), true)))
    .map((endpoint) => {
      // New CDN names must retain DNS resolution through the CDN, never an
      // origin-IP substitution or an implicit omission from the subscription.
      const address = isIP(endpoint.address) ? endpoint.address : (MACOS_IP_BY_HOST[endpoint.address] ?? endpoint.address);
      return xrayOutbound({ ...endpoint, address }, bundle.xrayUuid, secure);
    })
    .filter((outbound): outbound is Record<string, unknown> => outbound !== null);
}

/** Names for the authenticated desktop profile only; no extra topology is exported. */
export function macosEndpointDisplayNames(bundle: ClientBundle, secure: SecureConfig): Record<string, string> {
  const available = new Set(macosEndpoints(bundle, secure).map(outbound => outbound.tag));
  return Object.fromEntries(bundle.endpoints
    .filter(endpoint => available.has(endpoint.id))
    .map(endpoint => [endpoint.id, subscriptionDisplayName(endpoint)]));
}

function macosRegionTags(outbounds: Record<string, unknown>[], region: "de" | "us"): string[] {
  const prefix = region + "-";
  const tags = outbounds
    .map((outbound) => String(outbound.tag))
    // Helsinki is an explicit cross-region leastPing candidate: Smart Auto
    // may choose it for either regional policy when it has the lower latency.
    .filter((tag) => tag.startsWith("fi-") || tag.startsWith(prefix) || tag.startsWith("smart-" + region + "-") || tag.startsWith("full-" + region + "-"));
  return tags;
}

function macosFallbackTag(tags: string[], preferred: string): string {
  return tags.includes(preferred) ? preferred : tags[0];
}

type MacosManagedGroup = { group: BezGroup; tag: string; domains: string[]; ips: string[] };

/** Compile declarative group membership, including legacy route targets, once. */
function macosManagedGroups(publication: BezPublication, policy: SmartDnsPolicy, mode: MacosXrayMode) {
  const groups: MacosManagedGroup[] = publication.groups.map(value=>{
    const group={...value,domains:[...value.domains]};
    const preset=bezGroupRoutePresets.find(item=>item.id===group.id);
    const exact=new Set(preset?.domainSelectors.filter(value=>value.startsWith("full:")).map(value=>value.slice(5)));
    return {group,tag:group.routingTag ?? "bez-user-"+group.id,
      domains:group.domains.map(host=>(exact.has(host)?"full:":"domain:")+host),
      // Compact client GeoIP intentionally has no telegram category.
      ips:preset ? preset.ipSelectors.filter(value=>!value.startsWith("geoip:")) : []};
  });
  const owner=(selector:string,ip=false) => {
    if(ip || selector.startsWith("geosite:")) {
      return groups.find(item=>{
        const preset=bezGroupRoutePresets.find(p=>p.id===item.group.id);
        return (ip && preset?.ipSelectors.some(value=>value===selector))
          || (selector.startsWith("geosite:") && preset?.otherDomainSelectors.some(value=>value===selector));
      });
    }
    const host=selector.replace(/^(domain|full):/,"");
    return groups.flatMap(item=>item.group.domains
      .filter(domain=>host===domain || host.endsWith("."+domain))
      .map(domain=>({item,length:domain.length}))).sort((a,b)=>b.length-a.length)[0]?.item;
  };
  const inherited: Array<{group:MacosManagedGroup|undefined;rule:Record<string,unknown>}>=[];
  if(mode==="smart") {
    for(const source of compileVpnRoutingRules(policy.rules ?? migrateLegacySmartDnsPolicyToRoutingRules(policy))) {
      if(source.through[0]!=="vusa")continue;
      const fallbackId=bezGroupRoutePresets.find(preset=>preset.legacyTargets.some(target=>target===source.through[0]))?.id;
      const fallback=groups.find(item=>item.group.id===fallbackId);
      const addHost=(item:MacosManagedGroup|undefined,selector:string)=>{
        if(!item || !/^(domain|full):/.test(selector))return;
        const host=selector.replace(/^(domain|full):/,"");
        if(host.includes(".") && !item.group.domains.includes(host))item.group.domains.push(host);
      };
      if(source.domain.length && source.ip.length) {
        const owners=[...source.domain.map(value=>owner(value)??fallback),...source.ip.map(value=>owner(value,true)??fallback)];
        const selected=owners.every(item=>item===owners[0])?owners[0]:fallback;
        source.domain.forEach(value=>addHost(selected,value));
        inherited.push({group:selected,rule:{type:"field",domain:source.domain,ip:source.ip}});
        continue;
      }
      for(const [field,selectors] of [["domain",source.domain],["ip",source.ip]] as const) {
        const buckets=new Map<MacosManagedGroup|undefined,string[]>();
        for(const selector of selectors) {
          const selected=owner(selector,field==="ip")??fallback;
          if(field==="domain")addHost(selected,selector);
          buckets.set(selected,[...(buckets.get(selected)??[]),selector]);
        }
        for(const [selected,values] of buckets)inherited.push({group:selected,rule:{type:"field",[field]:values}});
      }
    }
  }
  bezPublicationSchema.parse({...publication,groups:groups.map(item=>item.group)});
  return {groups,inherited};
}

/** Generate the macOS Xray profile for rootless system-proxy operation. */
export function macosXraySubscription(
  bundle: ClientBundle,
  secure: SecureConfig,
  policy: SmartDnsPolicy,
  mode: MacosXrayMode,
  publication: BezPublication = embeddedBezPublication(),
  options: {retainRemovedPresetScopes?:boolean; keepRegionalMain?:boolean} = {},
): Record<string, unknown> {
  const outbounds = macosEndpoints(bundle, secure);
  if (!outbounds.length) {
    throw new Error("client has no macOS Xray compatible endpoints");
  }

  const allTags = outbounds.map((outbound) => String(outbound.tag));
  const regionalTags = macosRegionTags(outbounds, "de");
  const deTags = regionalTags.length ? regionalTags : ["block"];
  const autoIds = new Set(bundle.endpoints.filter(isAutomaticEndpoint).map((endpoint) => endpoint.id));
  const allRelayTags = allTags.filter((tag) => autoIds.has(tag));
  const allTagsForAuto = allRelayTags.length ? allRelayTags : allTags;
  const managed = macosManagedGroups(publication, policy, mode);
  const mainTag = mode === "smart" ? "bez-de" : "bez-all";
  // Keep the historical tag and cold-start preference, not the old country lock.
  const publicIds = new Set(bundle.endpoints.filter(endpoint => endpoint.enabled && endpoint.config.public_catalog !== false).map(endpoint => endpoint.id));
  const mainTags = options.keepRegionalMain ? deTags : [...new Set([...regionalTags, ...allTags.filter(tag => publicIds.has(tag))])];
  const smartSelector = mainTags.length ? mainTags : ["block"];
  const smartFallback = macosFallbackTag(smartSelector, "de-httpupgrade");

  // Local and control-plane names must not recurse into the tunnel.
  const localDirectRules = [{ type: "field", domain: ["domain:local", "domain:lan", "full:localhost", ...getInfrastructureConfig().routing.subscriptionDirectDomains.map((domain) => "domain:" + domain)], outboundTag: "direct" }];
  const rules: Record<string, unknown>[] = [
    ...(BEZ_CONTROL_DIRECT_CIDRS.length
      ? [{ type: "field", ruleTag: "bez-control-direct", ip: [...BEZ_CONTROL_DIRECT_CIDRS], outboundTag: "direct" }]
      : []),
    ...(mode === "smart" && clientRoutingPolicyFromSmartDns(policy).block.length
      ? [{ type: "field", domain: xrayDomains(clientRoutingPolicyFromSmartDns(policy).block), outboundTag: "block" }]
      : []),
    { type: "field", ip: PRIVATE_CIDRS, outboundTag: "direct" },
    { type: "field", domain: [...GOOGLE_DIRECT_DOMAIN_RULES], outboundTag: "direct" },
    { type: "field", ip: [...GOOGLE_DIRECT_IP_RULES], outboundTag: "direct" },
  ];
  rules.push(...localDirectRules);
  const domainRules: Array<{id:string;selector:string;target:string}> = managed.groups.flatMap(item=>
    item.domains.map(selector=>({id:item.group.id,selector,target:item.group.enabled?item.tag:mainTag})));
  // A removed shipped preset leaves its old scopes on main. Existing ordinary
  // groups may claim any of those scopes without reviving the deleted preset.
  for (const preset of options.retainRemovedPresetScopes === false ? [] : bezGroupRoutePresets) {
    if (managed.groups.some(item=>item.group.id===preset.id)) continue;
    for (const selector of preset.domainSelectors) {
      const host=selector.replace(/^(domain|full):/,"");
      const claimed=managed.groups.some(item=>item.group.domains.some(domain=>host===domain || host.endsWith("."+domain)));
      if (!claimed) domainRules.push({id:preset.id,selector,target:mainTag});
    }
  }
  domainRules.sort((a,b)=>b.selector.replace(/^(domain|full):/,"").length-a.selector.replace(/^(domain|full):/,"").length);
  for (const [index,item] of domainRules.entries()) {
    rules.push({type:"field",ruleTag:"bez-group-"+item.id+"-domain-"+index,domain:[item.selector],balancerTag:item.target});
  }
  for (const item of managed.groups) {
    const target=item.group.enabled?item.tag:mainTag;
    if (item.ips.length) rules.push({type:"field",ruleTag:"bez-group-"+item.group.id+"-ips",ip:item.ips,balancerTag:target});
  }
  for (const preset of options.retainRemovedPresetScopes === false ? [] : bezGroupRoutePresets) {
    if (managed.groups.some(item=>item.group.id===preset.id)) continue;
    const ips=preset.ipSelectors.filter(value=>!value.startsWith("geoip:"));
    if (ips.length) rules.push({type:"field",ruleTag:"bez-group-"+preset.id+"-retired-ips",ip:ips,balancerTag:mainTag});
  }
  for (const [index,item] of managed.inherited.entries()) {
    const target = item.group?.group.enabled ? item.group.tag : mainTag;
    rules.push({...item.rule,ruleTag:"bez-group-"+(item.group?.group.id??"main")+"-source-"+index,balancerTag:target});
  }
  if (mode === "smart") {
    const proxyRules = macosDomainRules(policy, "vpn2", "proxy").map((rule) => ({ ...rule, outboundTag: undefined, balancerTag: "bez-de" }));
    rules.push(...proxyRules);
    rules.push({
      type: "field",
      domain: MACOS_ALWAYS_PROXY_DOMAINS.map((domain) => "domain:" + domain),
      balancerTag: "bez-de",
    });
  }

  if (mode === "ru") {
    // Everything that is not Russian goes through the VPN; Russian domains
    // and Russian addresses stay direct. The geo databases are the RU-only
    // pair the panel builds daily (category-ru domains, ru addresses), so the
    // client needs no domain list of its own and the file stays small.
    rules.push({ type: "field", domain: ["geosite:category-ru"], outboundTag: "direct" });
    rules.push({ type: "field", ip: ["geoip:ru"], outboundTag: "direct" });
    rules.push({ type: "field", network: "tcp,udp", balancerTag: "bez-all" });
  } else if (mode === "all") {
    rules.push({ type: "field", network: "tcp,udp", balancerTag: "bez-all" });
  } else {
    rules.push({ type: "field", network: "tcp,udp", outboundTag: "direct" });
  }

  const balancers: Record<string, unknown>[] = [];
  if (mode === "smart") {
    balancers.push({ tag: "bez-de", selector: smartSelector, fallbackTag: smartFallback, strategy: { type: "leastPing" } });
  }
  for (const item of managed.groups) {
    if (!item.group.enabled) continue;
    const cc = item.group.country;
    const regional = cc === "auto" ? allTagsForAuto : allTags.filter(tag => tag.startsWith(cc+"-") || tag.startsWith("smart-"+cc+"-") || tag.startsWith("full-"+cc+"-"));
    const selector = regional.length ? regional : (mode === "smart" ? deTags : allTagsForAuto);
    balancers.push({tag:item.tag,selector,fallbackTag:selector[0],strategy:{type:"leastPing"}});
  }
  if (mode === "all" || mode === "ru") {
    const selector = allTagsForAuto;
    const fallbackTag = selector[0];
    balancers.push({ tag: "bez-all", selector, fallbackTag, strategy: { type: "leastPing" } });
  }

  const proxySniffing = {
    enabled: true,
    destOverride: ["http", "tls", "quic"],
    routeOnly: true,
  };
  return {
    bezPolicy: {schema:1,groups:managed.groups.map(item=>item.group)},
    log: { loglevel: "warning" },
    inbounds: [
      { tag: "socks-in", port: 10808, listen: "127.0.0.1", protocol: "socks", settings: { auth: "noauth", udp: true }, sniffing: proxySniffing },
      { tag: "http-in", port: 10809, listen: "127.0.0.1", protocol: "http", sniffing: proxySniffing },
    ],
    outbounds: [...outbounds, { tag: "direct", protocol: "freedom" }, { tag: "block", protocol: "blackhole" }],
    observatory: {
      subjectSelector: allTags,
      probeUrl: "https://www.gstatic.com/generate_204",
      probeInterval: "10s",
      enableConcurrency: true,
    },
    routing: {
      domainStrategy: secure.defaults.domain_strategy,
      rules,
      balancers,
    },
  };
}

/** Relay-only AUTO first, followed by explicitly pinned direct profiles for manual selection. */
export function happJsonSubscription(
  bundle: ClientBundle, secure: SecureConfig, policy: SmartDnsPolicy,
  quality: readonly EndpointQuality[] = [],
): Record<string, unknown>[] {
  const ordered = orderedSubscriptionEndpoints(bundle.endpoints);
  // Pinned direct routes remain separate manual choices. Preserve the catalog's
  // health order; historical AUTO quality must not promote an unavailable pin.
  const manual: Record<string, unknown>[] = [];
  const seen = new Set<string>();
  for (const endpoint of ordered) {
    if (endpoint.config.subscription_pinned !== true
      || (!isSubscriptionEndpoint(endpoint.id) && !isPublicCatalogEndpoint(endpoint))
      || isAutomaticRelayEndpoint(endpoint)
      || seen.has(endpoint.id)) continue;
    const outbound = xrayOutbound(endpoint, bundle.xrayUuid, secure);
    if (!outbound) continue;
    seen.add(endpoint.id);
    manual.push({
      remarks: endpoint.label,
      meta: { serverDescription: "Закреплённый профиль для ручного выбора" },
      log: { loglevel: "warning" },
      inbounds: [
        { tag: "socks-in", port: 10808, listen: "127.0.0.1", protocol: "socks", settings: { auth: "noauth", udp: true } },
        { tag: "http-in", port: 10809, listen: "127.0.0.1", protocol: "http" },
      ],
      outbounds: [outbound, { tag: "direct", protocol: "freedom" }],
      routing: {
        domainStrategy: "IPIfNonMatch",
        rules: [
          { type: "field", ip: PRIVATE_CIDRS, outboundTag: "direct" },
          { type: "field", domain: [...GOOGLE_DIRECT_DOMAIN_RULES], outboundTag: "direct" },
          { type: "field", ip: [...GOOGLE_DIRECT_IP_RULES], outboundTag: "direct" },
          { type: "field", domain: ["geosite:category-ru"], outboundTag: "direct" },
          { type: "field", ip: ["geoip:ru"], outboundTag: "direct" },
          { type: "field", network: "tcp,udp", outboundTag: endpoint.id },
        ],
      },
    });
  }

  const byId = new Map(quality.map((item) => [item.endpointId, item]));
  const endpoints = ordered.slice().sort((a, b) => {
    const left = byId.get(a.id), right = byId.get(b.id);
    const reliability = (right?.reliability ?? -1) - (left?.reliability ?? -1);
    if (reliability) return reliability;
    return (left?.latencyMs ?? Infinity) - (right?.latencyMs ?? Infinity) || a.sort_order - b.sort_order;
  });
  const choices = endpoints.filter(isHysteria2AutomaticEndpoint);
  if (!choices.length) {
    if (manual.length) return manual;
    throw new Error("No verified Russian relay hop available for AUTO; refusing direct foreign fallback");
  }
  // Preserve each region for service-specific routing; quality already ranks the hops.
  const candidates = choices;
  // Happ has its own existing route policy. Only the legacy-target presets
  // participate there; editable desktop groups and retired scopes belong to Bez.
  const defaults=embeddedBezPublication();
  const legacyPresetIds=new Set<string>(bezGroupRoutePresets.filter(preset=>preset.legacyTargets.length).map(preset=>preset.id));
  const publication={...defaults,groups:defaults.groups.filter(group=>legacyPresetIds.has(group.id))};
  const auto = macosXraySubscription({ ...bundle, endpoints: candidates }, secure, policy, "smart", publication, {retainRemovedPresetScopes:false, keepRegionalMain:true});
  delete auto.bezPolicy;
  const outbounds = auto.outbounds as Record<string, unknown>[];
  const rank = new Map(candidates.map((endpoint, index) => [endpoint.id, index]));
  const routing = auto.routing as Record<string, unknown>;
  routing.domainStrategy = "IPIfNonMatch";
  const rules = routing.rules as Record<string, unknown>[];
  const last = rules.pop()!;
  // Country bypass wins over specific SmartDNS proxy rules.
  rules.unshift(
    { type: "field", domain: ["geosite:category-ru"], outboundTag: "direct" },
    { type: "field", ip: ["geoip:ru"], outboundTag: "direct" },
  );
  rules.push({ ...last, balancerTag: "bez-all" });
  const autoTags = outbounds.filter((outbound) => outbound.protocol !== "freedom" && outbound.protocol !== "blackhole").map((outbound) => String(outbound.tag));
  (routing.balancers as Record<string, unknown>[]).push({ tag: "bez-all", selector: autoTags, strategy: { type: "leastPing" } });
  for (const balancer of routing.balancers as Record<string, unknown>[]) {
    const tags = (balancer.selector as string[]).sort((a, b) => (rank.get(a) ?? 999) - (rank.get(b) ?? 999));
    balancer.fallbackTag = tags[0];
  }
  (auto.observatory as Record<string, unknown>).subjectSelector = outbounds
    .filter((outbound) => outbound.protocol !== "freedom" && outbound.protocol !== "blackhole")
    .map((outbound) => String(outbound.tag));
  auto.remarks = "⚡ Авто · стабильный";
  auto.meta = { serverDescription: "Автоматический выбор опубликованного маршрута: история стабильности и живая проверка каждые 10 с" };
  return [auto, ...manual];
}

export async function bundleByToken(pool: DbPool, token: string): Promise<ClientBundle | null> {
  const result = await pool.query(
    `select
       a.id::text as account_id,
       a.display_name,
       a.login,
       a.endpoint_scope,
       vc.id::text as client_id,
       vc.xray_uuid::text as xray_uuid,
       st.token
     from subscription_tokens st
     join vpn_clients vc on vc.id = st.client_id
     join accounts a on a.id = vc.account_id
     where st.token = $1 and st.enabled = true and vc.enabled = true and a.enabled = true`,
    [token],
  );
  const row = result.rows[0];
  if (!row) {
    return null;
  }
  await pool.query("update subscription_tokens set last_used_at = now() where token = $1", [token]);
  const endpoints = await endpointsForClient(pool, row.client_id, row.endpoint_scope);
  return {
    accountId: row.account_id,
    clientId: row.client_id,
    displayName: row.display_name,
    login: row.login,
    xrayUuid: row.xray_uuid,
    token: row.token,
    endpoints,
  };
}

export async function bundleByAccount(pool: DbPool, accountId: string): Promise<ClientBundle | null> {
  const result = await pool.query(
    `select
       a.id::text as account_id,
       a.display_name,
       a.login,
       a.endpoint_scope,
       vc.id::text as client_id,
       vc.xray_uuid::text as xray_uuid,
       (
         select st.token from subscription_tokens st
         where st.client_id = vc.id and st.enabled = true
         order by st.created_at desc limit 1
       ) as token
     from accounts a
     join vpn_clients vc on vc.account_id = a.id
     where a.id = $1 and a.enabled = true and vc.enabled = true`,
    [accountId],
  );
  const row = result.rows[0];
  if (!row?.token) {
    return null;
  }
  return {
    accountId: row.account_id,
    clientId: row.client_id,
    displayName: row.display_name,
    login: row.login,
    xrayUuid: row.xray_uuid,
    token: row.token,
    endpoints: await endpointsForClient(pool, row.client_id, row.endpoint_scope),
  };
}

export async function endpointsForClient(pool: DbPool, clientId: string, scope: "all" | "working" = "all"): Promise<Endpoint[]> {
  const result = await pool.query<Endpoint>(
    `select e.id, e.label, e.kind, e.address, e.port, e.profile_id, e.enabled, e.sort_order, e.config
     from client_profiles cp
     join endpoints e on e.id = cp.endpoint_id
     where cp.client_id = $1
     order by e.sort_order, e.id`,
    [clientId],
  );
  const [scores, health] = await Promise.all([getVpnTestEndpointScores(pool), getEndpointHealth(pool)]);
  return orderAccountSubscriptionEndpoints(result.rows, scores, health, scope);
}

/**
 * Return every enabled endpoint assigned to a client for authenticated health
 * probes. The normal subscription deliberately omits diagnostic transports
 * and unhealthy public fallbacks; using that filtered view as a probe source
 * creates a feedback loop where omitted endpoints can never be measured.
 */
export async function diagnosticEndpointsForClient(pool: DbPool, clientId: string): Promise<Endpoint[]> {
  const result = await pool.query<Endpoint>(
    `select e.id, e.label, e.kind, e.address, e.port, e.profile_id, e.enabled, e.sort_order, e.config
     from client_profiles cp
     join endpoints e on e.id = cp.endpoint_id
     where cp.client_id = $1 and e.enabled = true
     order by e.sort_order, e.id`,
    [clientId],
  );
  return result.rows;
}

export function subscriptionUrl(baseUrl: string, token: string, format = "plain"): string {
  return `${baseUrl}/sub/${encodeURIComponent(token)}/${format}`;
}

/** One URL delivers both V2Box servers and full client-side routing on update. */
export function v2boxManagedSubscriptionUrl(subUrl: string): string {
  return subUrl.replace(/(\/sub\/[^/?#]+)\/(?:plain|v2ray|happ|happ-json)(?=[?#]|$)/, "$1/happ-json");
}

/** One-tap onboarding, no local per-site rule configuration. */
export function v2boxDeeplink(subUrl: string): string {
  return `v2box://install-sub?url=${encodeURIComponent(v2boxManagedSubscriptionUrl(subUrl))}&name=${encodeURIComponent("BezVPN")}`;
}

export function happDeeplink(subUrl: string): string {
  // The native Happ import button supplies the automatic profile to every user;
  // the plain URL remains unchanged for Streisand and other URI-list clients.
  subUrl = subUrl.replace(/(\/sub\/[^/?#]+)\/(?:plain|v2ray|happ)(?=[?#]|$)/, "$1/happ-json");
  return `happ://subscription-url/add/${Buffer.from(subUrl, "utf8").toString("base64url")}`;
}

export function happInstallDeeplink(providerCode: string, installCode: string): string {
  return `happ://install/${providerCode}/${installCode}`;
}

export function announceHeader(message: string): string {
  return `base64:${Buffer.from(message, "utf8").toString("base64")}`;
}

const nameOverrides: Record<string, string> = getInfrastructureConfig().announceNameOverrides;

const weekdayGenitive: Record<number, string> = {
  0: "воскресенья", 1: "понедельника", 2: "вторника", 3: "среды",
  4: "четверга", 5: "пятницы", 6: "субботы",
};

const weekdayNominative: Record<number, string> = {
  0: "воскресенье", 1: "понедельник", 2: "вторник", 3: "среду",
  4: "четверг", 5: "пятницу", 6: "субботу",
};

export function personalizedAnnounce(displayName: string, login: string, now: Date = new Date()): string {
  const name = nameOverrides[login] || displayName;
  const greeting = pickGreeting(login, now);
  return renderGreeting(greeting, name, weekdayNominative[now.getDay()]);
}
