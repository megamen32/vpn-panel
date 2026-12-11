import { createPrivateKey, createPublicKey } from "node:crypto";

export type JsonObject = Record<string, unknown>;

export const HAOS_AUTO_CLIENT_LOGIN = "haos-smart-edge-router";
export const HAOS_REGIONAL_AUTO = [
  { region: "de", endpoint: "full-de-relay", port: 23444, socksPort: 21184, group: "de-regional", tag: "de-panel-auto" },
  { region: "us", endpoint: "full-us-relay", port: 23446, socksPort: 21180, group: "us-regional", tag: "us-panel-auto" },
  { region: "fi", endpoint: "fi-helsinki-relay", port: 23448, socksPort: 21186, group: "fi-regional", tag: "fi-panel-auto" },
] as const;
export const HAOS_REGIONAL_AUTO_TAGS = HAOS_REGIONAL_AUTO.map((item) => item.tag);
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function record(value: unknown, label: string): JsonObject {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new Error("HAOS regional AUTO: invalid " + label);
  }
  return value as JsonObject;
}

function objects(value: unknown, label: string): JsonObject[] {
  if (!Array.isArray(value)) throw new Error("HAOS regional AUTO: missing " + label);
  return value.map((item) => record(item, label));
}

function one(items: JsonObject[], tag: string): JsonObject {
  const found = items.filter((item) => item.tag === tag);
  if (found.length !== 1) throw new Error("HAOS regional AUTO: expected one " + tag);
  return found[0];
}

function publicKey(privateKey: unknown): string {
  if (typeof privateKey !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(privateKey)) {
    throw new Error("HAOS regional AUTO: invalid native Reality key");
  }
  const bytes = Buffer.from(privateKey, "base64url");
  if (bytes.length !== 32) throw new Error("HAOS regional AUTO: invalid native Reality key");
  const key = createPrivateKey({
    key: Buffer.concat([Buffer.from("302e020100300506032b656e04220420", "hex"), bytes]),
    format: "der", type: "pkcs8",
  });
  return createPublicKey(key).export({ format: "der", type: "spki" }).subarray(-32).toString("base64url");
}

/** Build LAN relay leaves only from a native config that authorizes this service identity. */
export function regionalAutoLeavesFromNative(
  nativeInput: JsonObject,
  uuid: string,
  serverNames: Record<string, string>,
  fingerprint = "chrome",
): JsonObject[] {
  if (!UUID.test(uuid)) throw new Error("HAOS regional AUTO: invalid service UUID");
  const inbounds = objects(nativeInput.inbounds, "native inbounds");
  const outbounds = objects(nativeInput.outbounds, "native outbounds");
  const routing = record(nativeInput.routing, "native routing");
  const rules = objects(routing.rules, "native routing rules");
  const leaves = HAOS_REGIONAL_AUTO.map((spec) => {
    const inbound = one(inbounds, spec.endpoint);
    if (inbound.protocol !== "vless" || inbound.port !== spec.port) {
      throw new Error("HAOS regional AUTO: native listener mismatch for " + spec.endpoint);
    }
    const settings = record(inbound.settings, "native VLESS settings");
    const clients = objects(settings.clients, "native clients");
    const client = clients.find((item) => item.id === uuid);
    if (!client || client.flow !== "xtls-rprx-vision") {
      throw new Error("HAOS regional AUTO: service client is not authorized for " + spec.endpoint);
    }
    const stream = record(inbound.streamSettings, "native stream settings");
    const reality = record(stream.realitySettings, "native Reality settings");
    const serverName = serverNames[spec.region];
    if (stream.security !== "reality" || !serverName ||
        !Array.isArray(reality.serverNames) || !reality.serverNames.includes(serverName)) {
      throw new Error("HAOS regional AUTO: native SNI mismatch for " + spec.endpoint);
    }
    const shortIds = reality.shortIds;
    if (!Array.isArray(shortIds) || typeof shortIds[0] !== "string") {
      throw new Error("HAOS regional AUTO: native short ID is missing");
    }
    const autoTag = "to-" + spec.region + "-geo-auto";
    const auto = one(outbounds, autoTag);
    const servers = record(auto.settings, "AUTO SOCKS settings").servers;
    if (auto.protocol !== "socks" || !Array.isArray(servers) || servers.length !== 1 ||
        record(servers[0], "AUTO SOCKS server").address !== "127.0.0.1" ||
        record(servers[0], "AUTO SOCKS server").port !== spec.socksPort ||
        !rules.some((rule) => Array.isArray(rule.inboundTag) && rule.inboundTag.includes(spec.endpoint) &&
          typeof rule.network === "string" && rule.network.split(",").includes("tcp") &&
          rule.outboundTag === autoTag)) {
      throw new Error("HAOS regional AUTO: native TCP route is not regional AUTO for " + spec.endpoint);
    }
    return {
      type: "vless", tag: spec.tag, server: "10.77.0.11", server_port: spec.port,
      uuid, flow: "xtls-rprx-vision",
      tls: {
        enabled: true, server_name: serverName,
        utls: { enabled: true, fingerprint },
        reality: { enabled: true, public_key: publicKey(reality.privateKey), short_id: shortIds[0] },
      },
    };
  });
  return normalizeRegionalAutoLeaves(leaves);
}

export function normalizeRegionalAutoLeaves(input: unknown): JsonObject[] {
  const leaves = objects(input, "regional leaves");
  if (leaves.length !== 3) throw new Error("HAOS regional AUTO: exactly three regional leaves are required");
  const result = HAOS_REGIONAL_AUTO.map((spec) => {
    const leaf = one(leaves, spec.tag);
    const tls = record(leaf.tls, "relay TLS");
    const utls = record(tls.utls, "relay uTLS");
    const reality = record(tls.reality, "relay Reality");
    if (leaf.type !== "vless" || leaf.server !== "10.77.0.11" || leaf.server_port !== spec.port ||
        typeof leaf.uuid !== "string" || !UUID.test(leaf.uuid) || leaf.flow !== "xtls-rprx-vision" ||
        tls.enabled !== true || tls.insecure === true || utls.enabled !== true || reality.enabled !== true ||
        typeof tls.server_name !== "string" || !/^[a-z0-9][a-z0-9.-]*[a-z0-9]$/i.test(tls.server_name) ||
        typeof utls.fingerprint !== "string" || !/^[a-z0-9_-]{1,40}$/i.test(utls.fingerprint) ||
        typeof reality.public_key !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(reality.public_key) ||
        typeof reality.short_id !== "string" || !/^(?:[a-f0-9]{2}){0,8}$/i.test(reality.short_id) ||
        leaf.detour !== undefined || leaf.transport !== undefined) {
      throw new Error("HAOS regional AUTO: invalid protected tuple for " + spec.tag);
    }
    return {
      type: "vless", tag: spec.tag, server: "10.77.0.11", server_port: spec.port,
      uuid: leaf.uuid, flow: "xtls-rprx-vision",
      tls: {
        enabled: true, server_name: tls.server_name,
        utls: { enabled: true, fingerprint: utls.fingerprint },
        reality: { enabled: true, public_key: reality.public_key, short_id: reality.short_id },
      },
    };
  });
  if (new Set(result.map((leaf) => leaf.uuid)).size !== 1) {
    throw new Error("HAOS regional AUTO: service identity differs between regions");
  }
  return result;
}

export function existingRegionalAutoLeaves(input: JsonObject): JsonObject[] {
  const leaves = objects(input.outbounds, "outbounds").filter((item) =>
    HAOS_REGIONAL_AUTO_TAGS.includes(item.tag as typeof HAOS_REGIONAL_AUTO_TAGS[number]));
  return leaves.length ? normalizeRegionalAutoLeaves(leaves) : [];
}

/** Preserve every original field and reserve; add the three leaves to four urltest pools. */
export function withRegionalAutoLeaves(input: JsonObject, leaves: JsonObject[]): JsonObject {
  const normalized = normalizeRegionalAutoLeaves(leaves);
  const output = structuredClone(input);
  const original = objects(output.outbounds, "outbounds");
  const owned = new Set<string>(HAOS_REGIONAL_AUTO_TAGS);
  const tags = original.map((item) => item.tag);
  if (new Set(tags).size !== tags.length) throw new Error("HAOS regional AUTO: duplicate outbound tags");
  const additions = new Map<string, string[]>([
    ...HAOS_REGIONAL_AUTO.map((spec) => [spec.group, [spec.tag]] as [string, string[]]),
    ["world-auto", [...HAOS_REGIONAL_AUTO_TAGS]],
  ]);
  for (const [tag] of additions) {
    const group = one(original, tag);
    if (group.type !== "urltest" || !Array.isArray(group.outbounds) ||
        !group.outbounds.every((member) => typeof member === "string")) {
      throw new Error("HAOS regional AUTO: invalid regional pool " + tag);
    }
    if (tag !== "world-auto" && group.outbounds.some((member) => owned.has(String(member)) &&
        !additions.get(tag)!.includes(String(member)))) {
      throw new Error("HAOS regional AUTO: wrong-country relay in " + tag);
    }
  }
  output.outbounds = [
    ...original.filter((item) => !owned.has(String(item.tag))).map((item) => {
      const extra = additions.get(String(item.tag));
      if (!extra) return item;
      const members = (item.outbounds as string[]).filter((member) => !owned.has(member));
      return { ...item, outbounds: [...members, ...extra] };
    }),
    ...normalized,
  ];
  return output;
}
