import { createPrivateKey, createPublicKey } from "node:crypto";
import { readFile } from "node:fs/promises";

import { loadSecureConfig } from "../secure-config.js";
import { existingRegionalAutoLeaves, HAOS_REGIONAL_AUTO_TAGS, withRegionalAutoLeaves } from "../haos-regional-autoheal.js";
import { loadRegionalAutohealLeaves } from "./render-haos-regional-autoheal.js";

const input = JSON.parse(await readFile("/dev/stdin", "utf8")) as Record<string, unknown>;
const outbounds = Array.isArray(input.outbounds) ? input.outbounds as Array<Record<string, unknown>> : null;
if (!outbounds) throw new Error("HAOS transport source has no outbounds array");

const secure = await loadSecureConfig(process.env.VPN_PANEL_SECURE_CONFIG || "/etc/vpn-panel/secure.json");
const inheritedAutoLeaves = existingRegionalAutoLeaves(input);
const autoLeaves = process.env.DATABASE_URL
  ? (await loadRegionalAutohealLeaves(secure, { required: inheritedAutoLeaves.length > 0 })).leaves
  : inheritedAutoLeaves;
const serverConfig = { ...(secure.server_configs.ru || {}), ...(secure.server_configs["regional-relays"] || {}) };
const required = (key: string): string => {
  const value = String(serverConfig[key] || "");
  if (!value) throw new Error(`missing required Finland transport field: ${key}`);
  return value;
};

const server = String(serverConfig.fi_connect_address || serverConfig.fi_address || "");
if (!server) throw new Error("missing required Finland transport field: fi_connect_address");

const fiUuid = required("fi_relay_uuid");

const finlandOutbound = {
  type: "vless",
  tag: "fi-helsinki",
  server,
  server_port: Number(serverConfig.fi_port || 443),
  uuid: fiUuid,
  flow: String(serverConfig.fi_flow || secure.defaults.flow),
  tls: {
    enabled: true,
    server_name: String(serverConfig.fi_sni || "www.google.com"),
    utls: { enabled: true, fingerprint: String(serverConfig.fi_fingerprint || secure.defaults.fingerprint) },
    reality: {
      enabled: true,
      public_key: required("fi_public_key"),
      short_id: required("fi_short_id"),
    },
  },
};

// Finland CDN leaves mirror the proven US CDN transport shape: the client
// connects to the CDN-style hostname, presents the box's own certificate SNI,
// and rides WebSocket on the path the edge proxies into xray. Without these
// fields the runtime keeps the historical single Reality transport, so the
// renderer stays deployable before the CDN front exists.
const cdnPort = Number(serverConfig.fi_cdn_port || 443);
const cdnSni = String(serverConfig.fi_cdn_sni || "fi-vpn.example.com");
const cdnFingerprint = String(serverConfig.fi_cdn_fingerprint || "ios");
// Measured from the HAOS edge on 2026-10-29: the first SYN to the Finnish
// front is repeatedly dropped on the RU uplink, so fresh connections only
// establish after 1s/2s/4s TCP retransmit rounds. The sing-box default dial
// window aborts exactly those probes, which would leave the CDN leaves
// permanently unhealthy, so give the Finnish CDN leaves a wider dial budget.
const cdnConnectTimeout = String(serverConfig.fi_cdn_connect_timeout || "10s");
const cdnOutbound = (tag: string, address: string, path: string): Record<string, unknown> => ({
  type: "vless",
  tag,
  server: address,
  server_port: cdnPort,
  connect_timeout: cdnConnectTimeout,
  uuid: fiUuid,
  tls: {
    enabled: true,
    server_name: cdnSni,
    utls: { enabled: true, fingerprint: cdnFingerprint },
  },
  transport: { type: "ws", path, headers: { Host: address } },
});
const finlandCdnOutbounds = [
  ...(serverConfig.fi_cdn_address
    ? [cdnOutbound("fi-cdn", String(serverConfig.fi_cdn_address), String(serverConfig.fi_cdn_path || "/cdn-ws"))]
    : []),
  ...(serverConfig.fi_cdn2_address
    ? [cdnOutbound("fi-cdn2", String(serverConfig.fi_cdn2_address), String(serverConfig.fi_cdn2_path || "/cdn2-ws"))]
    : []),
];
const finlandRegionalOutbound: Record<string, unknown> | null = finlandCdnOutbounds.length > 0 || autoLeaves.length > 0
  ? {
      type: "urltest",
      tag: "fi-regional",
      outbounds: ["fi-helsinki", ...finlandCdnOutbounds.map((outbound) => String(outbound.tag))],
      url: "https://www.gstatic.com/generate_204",
      interval: "10s",
    }
  : null;
const finlandProxyTag = finlandRegionalOutbound ? "fi-regional" : "fi-helsinki";

const regionalMembers = (tag: string): string[] => {
  const group = outbounds.find((outbound) => outbound.tag === tag);
  const members = group?.type === "urltest" && Array.isArray(group.outbounds)
    ? group.outbounds.filter((member): member is string => typeof member === "string" && member.length > 0
      && !HAOS_REGIONAL_AUTO_TAGS.includes(member as typeof HAOS_REGIONAL_AUTO_TAGS[number]))
    : [];
  if (members.length === 0) throw new Error(`missing required regional transport group: ${tag}`);
  return members;
};

const telegramMembers = [...new Set([
  ...regionalMembers("de-regional"),
  "fi-helsinki",
  ...finlandCdnOutbounds.map((outbound) => String(outbound.tag)),
])];
// Owner directive (2026-11-09): world-auto carries every available panel VPS —
// the German lane, the Finnish lane and every US lane leaf together — so the
// default edge route survives one region going dark. The urltest prober still
// picks the fastest live leaf; regional groups are never nested, so only
// leaves may join. The managed US leaves are appended after the managed US
// section below builds them.
const finlandWorldMembers = ["fi-helsinki", ...finlandCdnOutbounds.map((outbound) => String(outbound.tag))];
const worldMembers = [...new Set([
  ...regionalMembers("de-regional"),
  ...finlandWorldMembers,
  ...regionalMembers("us-regional"),
])];

const telegramAutoOutbound = {
  type: "urltest",
  tag: "telegram-auto",
  outbounds: telegramMembers,
  url: "https://t.me/s/telegram",
  interval: "30s",
};

// Telegram DC TCP uses the existing authenticated smart-US relay on server-100.
// The relay's dedicated identity is optional so older HAOS configs remain valid.
const telegramProxy5 = serverConfig.telegram_proxy5_client as { id?: string } | undefined;
let telegramProxy5Outbound: Record<string, unknown> | null = null;
if (telegramProxy5?.id && serverConfig.private_key) {
  const privateBytes = Buffer.from(String(serverConfig.private_key), "base64url");
  if (privateBytes.length !== 32) throw new Error("invalid smart-US relay private key");
  const pkcs8 = Buffer.concat([Buffer.from("302e020100300506032b656e04220420", "hex"), privateBytes]);
  const privateKey = createPrivateKey({ key: pkcs8, format: "der", type: "pkcs8" });
  const publicDer = createPublicKey(privateKey).export({ format: "der", type: "spki" });
  const publicKey = publicDer.subarray(-32).toString("base64url");
  telegramProxy5Outbound = {
    type: "vless", tag: "telegram-proxy5-panel", server: "10.77.0.11", server_port: 23447,
    uuid: telegramProxy5.id, flow: "xtls-rprx-vision",
    tls: { enabled: true, server_name: "smart-us.runet.example.com", utls: { enabled: true, fingerprint: "chrome" },
      reality: { enabled: true, public_key: publicKey, short_id: String((serverConfig.short_ids as string[] | undefined)?.[0] || "") } },
  };
}
const telegramWebRule = {
  inbound: ["transparent-edge-http"],
  domain_suffix: ["telegram.org", "telegram.me", "t.me", "tdesktop.com", "telesco.pe", "telegra.ph"],
  outbound: "telegram-auto",
};

if (!Number.isInteger(finlandOutbound.server_port) || finlandOutbound.server_port < 1 || finlandOutbound.server_port > 65535) {
  throw new Error("invalid Finland transport port");
}
if (!Number.isInteger(cdnPort) || cdnPort < 1 || cdnPort > 65535) {
  throw new Error("invalid Finland CDN port");
}

// The regional importer starts from server-44's VLESS pool. Add the existing
// authenticated QUIC exit from the canonical panel config so the OpenAI
// US-first worker can probe it independently from the failing TCP transports.
// Health still decides selection; ordinary world/Telegram pools stay European.
const usHysteriaTag = "us-hysteria2";
const usHysteriaNode = secure.nodes.find((node) => node.id === usHysteriaTag && node.enabled);
let usHysteriaOutbound: Record<string, unknown> | null = null;
if (usHysteriaNode) {
  if (usHysteriaNode.kind !== "hysteria2") throw new Error("US Hysteria 2 endpoint has the wrong transport kind");
  const password = String(serverConfig.us_hysteria_auth || "");
  if (!password) throw new Error("missing required US Hysteria 2 credential");
  if (usHysteriaNode.port > 65535) throw new Error("invalid US Hysteria 2 port");
  regionalMembers("us-regional");
  usHysteriaOutbound = {
    type: "hysteria2",
    tag: usHysteriaTag,
    server: usHysteriaNode.address,
    server_port: usHysteriaNode.port,
    password,
    tls: {
      enabled: true,
      server_name: usHysteriaNode.sni || usHysteriaNode.query?.sni || String(serverConfig.us_hysteria_sni || usHysteriaNode.address),
      alpn: ["h3"],
    },
  };
}

// The proxied Cloudflare endpoint is separate from the older DNS-only US
// fronts. Keep the imported machine credential and let the hostname resolve
// to the CDN; the origin address must never replace this dial target.
const usCloudflareTag = "us-cloudflare";
const usCloudflareNode = secure.nodes.find((node) => node.id === usCloudflareTag && node.enabled);
let usCloudflareOutbound: Record<string, unknown> | null = null;
if (usCloudflareNode) {
  if (usCloudflareNode.kind !== "vless-ws" || (usCloudflareNode.query?.security || "tls") !== "tls") {
    throw new Error("US Cloudflare endpoint must use VLESS WebSocket over TLS");
  }
  if (usCloudflareNode.port > 65535) throw new Error("invalid US Cloudflare port");
  const uuid = outbounds.find((outbound) => outbound.tag === "us-cdn" && outbound.type === "vless")?.uuid;
  if (typeof uuid !== "string" || !uuid) throw new Error("missing imported US CDN machine credential");
  regionalMembers("us-regional");
  usCloudflareOutbound = {
    type: "vless",
    tag: usCloudflareTag,
    server: usCloudflareNode.address,
    server_port: usCloudflareNode.port,
    uuid,
    tls: {
      enabled: true,
      server_name: usCloudflareNode.sni || usCloudflareNode.query?.sni || usCloudflareNode.address,
      utls: { enabled: true, fingerprint: usCloudflareNode.query?.fp || secure.defaults.fingerprint },
      alpn: (usCloudflareNode.query?.alpn || "http/1.1").split(",").map((value) => value.trim()).filter(Boolean),
    },
    transport: {
      type: "ws",
      path: usCloudflareNode.query?.path || "/cdn-ws",
      headers: { Host: usCloudflareNode.query?.host || usCloudflareNode.address },
    },
  };
}
const managedUsTags = [usHysteriaTag, usCloudflareTag];
const managedUsOutbounds = [usHysteriaOutbound, usCloudflareOutbound]
  .filter((outbound): outbound is Record<string, unknown> => outbound !== null);
// world-auto also carries the managed US leaves, so a dead region cannot take
// the default edge route down. Only leaves may join: sing-box urltest groups
// cannot nest a regional group.
const worldAutoOutbound = {
  type: "urltest",
  tag: "world-auto",
  outbounds: [...new Set([
    ...worldMembers,
    ...managedUsOutbounds.map((outbound) => String(outbound.tag)),
  ])],
  url: "https://www.gstatic.com/generate_204",
  interval: "30s",
};

const finlandTags = ["fi-helsinki", "fi-cdn", "fi-cdn2", "fi-regional"];
// The HAOS runtime enables the RU proxy alongside Finland. The regional
// importer intentionally keeps only VLESS groups, so restore its direct leaf.
input.outbounds = [
  ...outbounds.filter((outbound) => ![...finlandTags, "world-auto", "telegram-auto", "direct", ...managedUsTags].includes(String(outbound.tag)))
    .map((outbound) => outbound.tag === "us-regional" ? {
      ...outbound,
      outbounds: [
        ...regionalMembers("us-regional").filter((tag) => !managedUsTags.includes(tag)),
        ...managedUsOutbounds.map((outbound) => String(outbound.tag)),
      ],
    } : outbound),
  ...managedUsOutbounds,
  ...(telegramProxy5Outbound ? [telegramProxy5Outbound] : []),
  finlandOutbound,
  ...finlandCdnOutbounds,
  ...(finlandRegionalOutbound ? [finlandRegionalOutbound] : []),
  worldAutoOutbound, telegramAutoOutbound, { type: "direct", tag: "direct" },
];
const route = input.route && typeof input.route === "object" && !Array.isArray(input.route)
  ? input.route as Record<string, unknown>
  : {};
const routeRules = Array.isArray(route.rules) ? route.rules as Array<Record<string, unknown>> : [];
route.rules = [telegramWebRule, ...routeRules.filter((rule) => {
  const inbound = Array.isArray(rule.inbound) ? rule.inbound : [];
  const suffixes = Array.isArray(rule.domain_suffix) ? rule.domain_suffix : [];
  return !(inbound.includes("transparent-edge-http") && suffixes.includes("t.me"));
}).map((rule) => {
  // The Finnish LAN/WAN proxy follows the health-checked regional lane as soon
  // as CDN leaves exist, even while the add-on option still names fi-helsinki.
  const inbound = Array.isArray(rule.inbound) ? rule.inbound : [];
  if (rule.outbound === "fi-helsinki" && inbound.some((name) => ["lan-fi-http", "wan-fi-http"].includes(String(name)))) {
    return { ...rule, outbound: finlandProxyTag };
  }
  return rule;
})];
route.final = "world-auto";
input.route = route;
process.stdout.write(`${JSON.stringify(autoLeaves.length ? withRegionalAutoLeaves(input, autoLeaves) : input)}\n`);
