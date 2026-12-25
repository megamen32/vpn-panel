import net from "node:net";
import { createPrivateKey, createPublicKey } from "node:crypto";

import { renderTelegramTransparentLaneCandidate, type TelegramTransparentLaneConfig } from "./telegram-transparent-lane.js";

export type XrayObject = Record<string, unknown>;

/** Keep standby Telegram TCP on the authenticated Proxy5-backed smart-US relay. */
export function withTelegramProxy5Tcp(
  input: XrayObject,
  regionalConfig: Record<string, unknown>,
): XrayObject {
  if (regionalConfig.proxy5_us_auto_enabled !== true) return input;
  const telegramClient = regionalConfig.telegram_proxy5_client as { id?: string } | undefined;
  const privateKeyValue = String(regionalConfig.private_key || "");
  const shortIds = regionalConfig.short_ids as string[] | undefined;
  if (!telegramClient?.id || !privateKeyValue || !shortIds?.[0]) {
    throw new Error("Telegram Proxy5 standby route requires its dedicated identity and Reality settings");
  }
  const privateBytes = Buffer.from(privateKeyValue, "base64url");
  if (privateBytes.length !== 32) throw new Error("invalid smart-US relay private key");
  const pkcs8 = Buffer.concat([Buffer.from("302e020100300506032b656e04220420", "hex"), privateBytes]);
  const privateKey = createPrivateKey({ key: pkcs8, format: "der", type: "pkcs8" });
  const publicKey = createPublicKey(privateKey).export({ format: "der", type: "spki" }).subarray(-32).toString("base64url");
  const tag = "to-us-proxy5-via-panel";
  const base = structuredClone(input);
  if (!Array.isArray(base.outbounds) || !base.routing || typeof base.routing !== "object") {
    throw new Error("Telegram Proxy5 standby route requires Xray outbounds and routing");
  }
  const routing = base.routing as { rules?: Array<Record<string, any>> };
  if (!Array.isArray(routing.rules)) throw new Error("Telegram Proxy5 standby route requires Xray routing rules");
  const telegramRules = routing.rules.filter((rule) => rule.comment === "vpn-panel:telegram-transparent-lane");
  const combined = telegramRules.find((rule) => String(rule.network || "").split(",").includes("tcp")
    && String(rule.network || "").split(",").includes("udp"));
  if (!combined) throw new Error("Telegram Proxy5 standby route requires the managed TCP/UDP Telegram rule");
  base.outbounds = [
    ...(base.outbounds as Array<Record<string, unknown>>).filter((outbound) => outbound.tag !== tag),
    {
      tag, protocol: "vless",
      settings: { vnext: [{ address: "10.77.0.11", port: 23447, users: [{ id: telegramClient.id, encryption: "none", flow: "xtls-rprx-vision" }] }] },
      streamSettings: { network: "tcp", security: "reality", realitySettings: {
        serverName: "smart-us.runet.example.com", fingerprint: "chrome", publicKey, shortId: shortIds[0],
      } },
    },
  ];
  routing.rules = routing.rules.filter((rule) => rule !== combined);
  const selectors = String(combined.network).split(",");
  const inboundTag = combined.inboundTag;
  routing.rules.unshift(
    { type: "field", inboundTag, network: "tcp", outboundTag: tag, comment: "vpn-panel:telegram-transparent-lane" },
    ...(selectors.includes("udp") ? [{ ...combined, network: "udp" }] : []),
  );
  return base;
}

const LAN_SMART_INBOUND_TAGS = new Set(["in-lan-smart-http", "in-lan-smart-tls"]);

/**
 * Add the already-generated Finland Reality lane to the transparent Telegram
 * edge. The regional generator wraps the direct FI Reality hop with the
 * host-local SSH SOCKS dialer, so this path does not depend on FI HY2.
 */
export function withRegionalFiTelegramLane(baseConfig: XrayObject, regionalConfig: XrayObject): XrayObject {
  const base = structuredClone(baseConfig) as XrayObject & {
    outbounds: XrayObject[];
    routing: { balancers?: Array<Record<string, any>>; rules?: Array<Record<string, any>>; [key: string]: any };
    observatory?: Record<string, any>;
  };
  const regional = regionalConfig as XrayObject & { outbounds?: XrayObject[] };
  const regionalOutbounds = Array.isArray(regional.outbounds) ? regional.outbounds : [];
  const fiTags = ["to-fi-reality", "to-fi-ssh-dialer"];
  const fiOutbounds = regionalOutbounds.filter((outbound) => fiTags.includes(String(outbound.tag)));
  const fiReality = fiOutbounds.find((outbound) => outbound.tag === "to-fi-reality");
  const fiDialer = fiOutbounds.find((outbound) => outbound.tag === "to-fi-ssh-dialer");
  if (!fiReality || !fiDialer) throw new Error("regional FI Telegram lane requires Reality and SSH SOCKS outbounds");
  const usBalancer = base.routing?.balancers?.find((balancer) => balancer.tag === "us-auto");
  const usLeaves = Array.isArray(usBalancer?.selector) ? usBalancer.selector.map(String) : [];
  const available = new Set(base.outbounds.map((outbound) => String(outbound.tag)));
  const selector = ["to-fi-reality", ...usLeaves.filter((tag) => available.has(tag))];
  if (selector.length < 2) throw new Error("Telegram FI lane requires FI plus a US fallback");
  const telegramBalancer = {
    tag: "telegram-auto",
    selector,
    fallbackTag: "to-fi-reality",
    strategy: { type: "leastPing" },
  };
  base.outbounds = [
    ...base.outbounds.filter((outbound) => !fiTags.includes(String(outbound.tag))),
    ...fiOutbounds,
  ];
  base.routing.balancers = [
    ...(base.routing.balancers || []).filter((balancer) => balancer.tag !== "telegram-auto"),
    telegramBalancer,
  ];
  base.observatory = {
    ...(base.observatory || {}),
    subjectSelector: [...new Set([
      ...(Array.isArray(base.observatory?.subjectSelector) ? base.observatory.subjectSelector.map(String) : []),
      ...selector,
    ])],
    probeUrl: "https://t.me/s/telegram",
    probeInterval: "30s",
  };
  return base;
}


/**
 * Add the live Finland Hysteria2 relay to the transparent Telegram edge.
 * The regional relay container owns this transport, so it is reachable from
 * server-44 without depending on a host-local SOCKS listener.
 */
export function withRegionalFiHysteria2TelegramLane(baseConfig: XrayObject, regionalConfig: XrayObject): XrayObject {
  const base = structuredClone(baseConfig) as XrayObject & {
    outbounds: XrayObject[];
    routing: { balancers?: Array<Record<string, any>>; [key: string]: any };
    observatory?: Record<string, any>;
  };
  const regional = regionalConfig as XrayObject & { outbounds?: XrayObject[] };
  const fi = regional.outbounds?.find((outbound) => outbound.tag === "to-fi-hysteria2");
  if (!fi) throw new Error("regional FI Telegram lane requires to-fi-hysteria2");
  const usBalancer = base.routing?.balancers?.find((balancer) => balancer.tag === "us-auto");
  const usLeaves = Array.isArray(usBalancer?.selector) ? usBalancer.selector.map(String) : [];
  const available = new Set(base.outbounds.map((outbound) => String(outbound.tag)));
  const selector = ["to-fi-hysteria2", ...usLeaves.filter((tag) => available.has(tag))];
  if (selector.length < 2) throw new Error("Telegram FI lane requires FI plus a US fallback");
  const telegramBalancer = {
    tag: "telegram-auto",
    selector,
    fallbackTag: "to-fi-hysteria2",
    strategy: { type: "leastPing" },
  };
  base.outbounds = [
    ...base.outbounds.filter((outbound) => outbound.tag !== "to-fi-hysteria2"),
    fi,
  ];
  base.routing.balancers = [
    ...(base.routing.balancers || []).filter((balancer) => balancer.tag !== "telegram-auto"),
    telegramBalancer,
  ];
  base.observatory = {
    ...(base.observatory || {}),
    subjectSelector: [...new Set([
      ...(Array.isArray(base.observatory?.subjectSelector) ? base.observatory.subjectSelector.map(String) : []),
      ...selector,
    ])],
    probeUrl: "https://t.me/s/telegram",
    probeInterval: "30s",
  };
  return base;
}

export type LanListenerProjection = (tags: Array<string | null>, listenAddress: string) => number[];

function projectLanListeners(tags: Array<string | null>): number[] {
  return tags.flatMap((tag, index) => tag !== null && LAN_SMART_INBOUND_TAGS.has(tag) ? [index] : []);
}

/** Derive the DNS-addressable Xray listeners for a second LAN Smart Edge. */
export function renderLanSmartEdgeConfig(
  baseConfig: XrayObject, listenAddress: string, project: LanListenerProjection = projectLanListeners,
): XrayObject {
  if (net.isIP(listenAddress) !== 4) {
    throw new Error(`LAN Smart Edge requires an IPv4 listen address, got ${JSON.stringify(listenAddress)}`);
  }
  const baseInbounds = baseConfig.inbounds;
  if (!Array.isArray(baseInbounds)) throw new Error("Xray config must contain an inbounds array");
  const tags = baseInbounds.map((inbound): string | null =>
    inbound && typeof inbound === "object" && !Array.isArray(inbound) ? String(inbound.tag) : null);
  const selected = project(tags, listenAddress);

  if (selected.length !== LAN_SMART_INBOUND_TAGS.size ||
      selected.some((index, position) => !Number.isSafeInteger(index) || !tags[index] ||
        !LAN_SMART_INBOUND_TAGS.has(tags[index]!) || (position > 0 && index <= selected[position - 1]))) {
    throw new Error("Xray config must contain both in-lan-smart-http and in-lan-smart-tls inbounds");
  }

  return { ...baseConfig, inbounds: selected.map((index) => ({ ...baseInbounds[index], listen: listenAddress })) };
}

/** Add the existing Telegram DC TPROXY candidate to the backup edge only. */
export function renderLanSmartEdgeWithTelegramTproxy(
  baseConfig: XrayObject,
  listenAddress: string,
  telegramConfig: TelegramTransparentLaneConfig,
  project?: LanListenerProjection,
): XrayObject {
  const edge = renderLanSmartEdgeConfig(baseConfig, listenAddress, project);
  const routing = baseConfig.routing as { balancers?: Array<{ tag?: string }> } | undefined;
  // The DE-only legacy group is unusable during a home-to-DE outage. The
  // backup edge already carries a US transport balancer, verified with native
  // Telegram replies; use it when present rather than pinning failover to DE.
  const outboundTag = routing?.balancers?.some((item) => item.tag === "telegram-auto")
    ? "telegram-auto"
    : routing?.balancers?.some((item) => item.tag === "us-auto")
      ? "us-auto"
      : telegramConfig.target.candidate.outboundTag;
  const candidate = renderTelegramTransparentLaneCandidate(edge, {
    ...telegramConfig,
    target: {
      ...telegramConfig.target,
      candidate: { ...telegramConfig.target.candidate, outboundTag },
    },
    tproxy: { ...telegramConfig.tproxy, listenAddress: "0.0.0.0" },
  });
  return candidate;
}
