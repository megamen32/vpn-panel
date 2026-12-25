import { LAN_PROXY_LANES, activeEndpointsForLane, type LanLane } from "./lan-proxy-contract.js";
import { HAOS_AUTO_CLIENT_LOGIN } from "./haos-regional-autoheal.js";
import type { SecureConfig } from "./secure-config.js";
import { singBoxOutboundFromEndpoint } from "./subscriptions.js";
import type { Endpoint } from "./types.js";

type SingBoxObject = Record<string, unknown>;

/** Observed facts only; loading the existing account belongs to the CLI adapter. */
export type Server44ServiceClient = {
  login: string;
  role: string;
  account_enabled: boolean;
  client_enabled: boolean | null;
  expires_at_ms: number | null;
  uuid: string | null;
  endpoints: string[];
};

const FULL_DE_ENDPOINT = "full-de-relay";
const FULL_DE_EXIT = "vpn2-example-com";
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** Pure selection of the existing authorized LAN service product. No credential fallback. */
export function server44FullDeOutbound(
  endpoints: Endpoint[], secure: SecureConfig, clients: readonly Server44ServiceClient[], nowMs: number,
): SingBoxObject {
  const client = clients[0];
  if (clients.length !== 1 || !client || client.login !== HAOS_AUTO_CLIENT_LOGIN ||
      client.role !== "user" || client.account_enabled !== true || client.client_enabled !== true ||
      !client.uuid || !UUID.test(client.uuid) || !Number.isFinite(nowMs) ||
      (client.expires_at_ms !== null && (!Number.isFinite(client.expires_at_ms) || client.expires_at_ms <= nowMs)) ||
      !client.endpoints.includes(FULL_DE_ENDPOINT)) {
    throw new Error("server-44 FullDE requires one enabled, unexpired, assigned LAN service client");
  }
  const matching = endpoints.filter((endpoint) => endpoint.id === FULL_DE_ENDPOINT);
  const nodes = secure.nodes.filter((node) => node.id === FULL_DE_ENDPOINT);
  const endpoint = matching[0], node = nodes[0];
  if (matching.length !== 1 || nodes.length !== 1 || !endpoint?.enabled || !node?.enabled ||
      endpoint.kind !== "vless-reality" || node.kind !== endpoint.kind ||
      endpoint.address !== node.address || endpoint.port !== node.port ||
      endpoint.config.exit_vps_id !== FULL_DE_EXIT || node.exit_vps_id !== FULL_DE_EXIT ||
      typeof node.sni !== "string" || !node.sni || endpoint.config.sni !== node.sni ||
      endpoint.config.public_key !== node.public_key || endpoint.config.short_id !== node.short_id) {
    throw new Error("server-44 FullDE requires the matching enabled catalog product and DE exit");
  }
  const outbound = singBoxOutboundFromEndpoint(endpoint, client.uuid, secure);
  if (!outbound || outbound.type !== "vless" || outbound.flow !== "xtls-rprx-vision") {
    throw new Error("server-44 FullDE catalog product is not sing-box compatible");
  }
  return outbound;
}

const URL_TEST_URL = "https://www.gstatic.com/generate_204";
const RESTRICTED_DOMAIN_SUFFIXES = [
  "telegram.org", "t.me", "tdesktop.com", "telesco.pe",
  "openai.com", "api.openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com",
  "googlevideo.com", "youtube.com", "youtu.be", "ytimg.com", "googleapis.com",
  "instagram.com", "cdninstagram.com", "fbcdn.net",
] as const;

function requireLane(id: LanLane["id"]): LanLane {
  const lane = LAN_PROXY_LANES.find((candidate) => candidate.id === id);
  if (!lane) throw new Error(`LAN proxy contract is missing the ${id} lane`);
  return lane;
}

function relayUuid(secure: SecureConfig): string {
  const config = secure.server_configs["regional-relays"];
  const relayClient = config?.relay_client as Record<string, unknown> | undefined;
  const uuid = config?.relay_uuid ?? relayClient?.id;
  if (typeof uuid !== "string" || !uuid) {
    throw new Error("regional-relays requires relay_uuid or relay_client.id for server-44 sing-box");
  }
  return uuid;
}

function regionalOutbounds(
  region: "de" | "us",
  endpoints: Endpoint[],
  secure: SecureConfig,
  uuid: string,
  selectEndpoints: typeof activeEndpointsForLane,
): SingBoxObject[] {
  const lane = requireLane(`${region}-http`);
  const activeIds = new Set(selectEndpoints(secure, lane).map((endpoint) => endpoint.id));
  const compatible = endpoints
    .filter((endpoint) => endpoint.enabled && activeIds.has(endpoint.id))
    // sing-box 1.13's VLESS converter intentionally accepts only the
    // transports it can express faithfully here (Reality/WS/HTTPUpgrade);
    // XHTTP/gRPC remain available to the Xray host and are not guessed.
    .map((endpoint) => {
      const outbound = singBoxOutboundFromEndpoint(endpoint, uuid, secure);
      if (!outbound) return null;
      // The LAN gateway reaches the VUSA Reality listener through its
      // alternate 23443 port; the public subscription keeps the canonical
      // 443 endpoint for clients whose path allows it.
      if (region === "us" && endpoint.id === "us-reality" && outbound.type === "vless") {
        return { ...outbound, server_port: 23443 };
      }
      return outbound;
    })
    .filter((outbound): outbound is SingBoxObject => outbound !== null);
  if (compatible.length === 0) {
    throw new Error(`server-44 ${region} regional selector has no compatible enabled endpoint`);
  }
  return compatible;
}

/** Generate the database-backed, regional sing-box LAN configuration for server-44. */
export function server44SingBoxConfig(
  endpoints: Endpoint[], secure: SecureConfig, clients: readonly Server44ServiceClient[], nowMs: number,
  selectEndpoints = activeEndpointsForLane,
): SingBoxObject {
  const uuid = relayUuid(secure);
  const deOutbounds = [server44FullDeOutbound(endpoints, secure, clients, nowMs)];
  const usOutbounds = regionalOutbounds("us", endpoints, secure, uuid, selectEndpoints);
  const deTags = deOutbounds.map((outbound) => String(outbound.tag));
  const usTags = usOutbounds.map((outbound) => String(outbound.tag));
  const usHttp = requireLane("us-http");
  const usSocks = requireLane("us-socks");
  const deHttp = requireLane("de-http");
  const deSocks = requireLane("de-socks");

  return {
    log: { level: "info" },
    inbounds: [
      { type: "http", tag: "in-http-us", listen: "0.0.0.0", listen_port: usHttp.port },
      { type: "socks", tag: "in-socks-us", listen: "0.0.0.0", listen_port: usSocks.port, udp_fragment: true },
      { type: "http", tag: "in-http-de", listen: "0.0.0.0", listen_port: deHttp.port },
      { type: "socks", tag: "in-socks-de", listen: "0.0.0.0", listen_port: deSocks.port, udp_fragment: true },
      { type: "http", tag: "in-http-smart", listen: "0.0.0.0", listen_port: 3129 },
    ],
    outbounds: [
      { type: "direct", tag: "direct" },
      { type: "block", tag: "block" },
      ...deOutbounds,
      ...usOutbounds,
      { type: "urltest", tag: "de-regional", outbounds: deTags, url: URL_TEST_URL, interval: "10s" },
      { type: "urltest", tag: "us-regional", outbounds: usTags, url: URL_TEST_URL, interval: "10s" },
    ],
    route: {
      rules: [
        { inbound: ["in-socks-us", "in-socks-de"], action: "sniff" },
        { ip_is_private: true, outbound: "direct" },
        { inbound: ["in-http-us", "in-socks-us"], outbound: "us-regional" },
        { inbound: ["in-http-de", "in-socks-de"], outbound: "de-regional" },
        { domain_suffix: [...RESTRICTED_DOMAIN_SUFFIXES], outbound: "de-regional" },
        { inbound: ["in-http-smart"], outbound: "de-regional" },
      ],
      final: "direct",
      auto_detect_interface: true,
    },
  };
}
