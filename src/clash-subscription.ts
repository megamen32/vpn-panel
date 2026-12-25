import type { SecureConfig } from "./secure-config.js";
import type { Endpoint } from "./types.js";
import type { ClientBundle } from "./subscriptions.js";
import {
  PRIVATE_CIDRS,
  endpointIconName,
  orderedSubscriptionEndpoints,
  queryConfig,
  stringConfig,
} from "./subscriptions.js";
import { ruGeoUrl } from "./ru-geo.js";

/**
 * Clash.Meta (mihomo) subscription.
 *
 * The Clash family — NekoBox for Android, FlClash, Clash.Meta itself — imports
 * a YAML document instead of a list of links, so this module renders the same
 * product the Xray and sing-box subscriptions sell: Russian destinations stay
 * on the direct line, everything else goes through the VPN.
 *
 * The document is written by the small emitter below instead of a YAML
 * library. The panel runs a production build with runtime dependencies only,
 * and the document is a plain block structure that does not justify a runtime
 * dependency. The tests parse the result with the `yaml` package, so the
 * emitter is checked against a real parser and not against itself.
 */

/** Routing modes of the Clash profile, mirroring the sing-box subscription. */
export type ClashMode = "all" | "ru";

export type ClashSubscriptionOptions = {
  /** "ru" keeps Russian destinations direct, "all" tunnels everything. */
  mode?: ClashMode;
  /** Public base URL of the panel, used to address the RU geo pair. */
  publicBaseUrl?: string;
};

type YamlScalar = string | number | boolean | null;
type YamlValue = YamlScalar | YamlValue[] | { [key: string]: YamlValue };

/** Characters that start a YAML indicator and therefore forbid a plain scalar. */
const YAML_INDICATOR_START = /^[-?:,[\]{}#&*!|>'"%@`]/;
/** Characters that carry a structural meaning inside a plain scalar. */
const YAML_UNSAFE_CHARS = /[:#[\]{}&*!|>'"%@`,]/;
/** Words a YAML parser reads as a boolean or as null instead of a string. */
const YAML_KEYWORD = /^(true|false|null|yes|no|on|off|y|n|~)$/i;
/** Shapes a YAML parser reads as a number instead of a string. */
const YAML_NUMBER = /^[-+]?(\d[\d_]*(\.[\d_]*)?([eE][-+]?\d+)?|\.[\d_]+([eE][-+]?\d+)?|0x[0-9a-fA-F]+|0o[0-7]+)$/;
/** Shapes a YAML parser may read as a timestamp instead of a string. */
const YAML_DATE = /^\d{4}-\d{2}-\d{2}([Tt ].*)?$/;

/**
 * Decide whether a string can be written as a plain YAML scalar.
 *
 * A plain scalar is prettier, but every one of them is a chance to write a
 * document that parses into something else: a name like "443" would become a
 * number, "on" would become a boolean, and a name with a colon would cut the
 * value short. Everything that is not provably safe is quoted.
 */
export function isPlainScalar(value: string): boolean {
  if (!value) return false;
  if (value !== value.trim()) return false;
  if (/[\u0000-\u001f\u007f]/.test(value)) return false;
  if (YAML_INDICATOR_START.test(value)) return false;
  if (YAML_UNSAFE_CHARS.test(value)) return false;
  if (YAML_KEYWORD.test(value)) return false;
  if (YAML_NUMBER.test(value)) return false;
  if (YAML_DATE.test(value)) return false;
  return true;
}

/** Render a string as a double-quoted YAML scalar with every escape resolved. */
export function quotedScalar(value: string): string {
  let out = '"';
  for (const char of value) {
    const code = char.codePointAt(0) ?? 0;
    if (char === '"') out += '\\"';
    else if (char === "\\") out += "\\\\";
    else if (char === "\n") out += "\\n";
    else if (char === "\r") out += "\\r";
    else if (char === "\t") out += "\\t";
    else if (code < 0x20 || code === 0x7f) out += "\\x" + code.toString(16).padStart(2, "0");
    else out += char;
  }
  return out + '"';
}

function scalarText(value: YamlScalar): string {
  if (value === null) return "null";
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "number") return String(value);
  return isPlainScalar(value) ? value : quotedScalar(value);
}

function isScalar(value: YamlValue): value is YamlScalar {
  return value === null || ["string", "number", "boolean"].includes(typeof value);
}

/**
 * Render a block structure as YAML lines.
 *
 * A mapping inside a list puts its first key on the dash line and keeps the
 * rest aligned under it, the shape every Clash configuration uses:
 *
 *     proxies:
 *       - name: "Smart DE"
 *         type: vless
 */
export function yamlLines(value: YamlValue, indent = 0): string[] {
  const pad = " ".repeat(indent);
  if (Array.isArray(value)) {
    const lines: string[] = [];
    for (const item of value) {
      if (isScalar(item)) {
        lines.push(`${pad}- ${scalarText(item)}`);
        continue;
      }
      const child = yamlLines(item, indent + 2);
      if (!child.length) {
        lines.push(`${pad}- {}`);
        continue;
      }
      lines.push(`${pad}- ${child[0].slice(indent + 2)}`);
      lines.push(...child.slice(1));
    }
    return lines;
  }
  if (typeof value === "object" && value !== null) {
    const lines: string[] = [];
    for (const [key, child] of Object.entries(value)) {
      if (isScalar(child)) {
        lines.push(`${pad}${key}: ${scalarText(child)}`);
        continue;
      }
      lines.push(`${pad}${key}:`);
      lines.push(...yamlLines(child, indent + 2));
    }
    return lines;
  }
  return [];
}

/** Render a block structure as a YAML document with an optional comment header. */
export function yamlDocument(value: YamlValue, header: string[] = []): string {
  // A comment must stay on one line. A newline inside a value that came from
  // the database would end the comment and turn the rest of the value into
  // content of the document.
  const comments = header
    .filter((line) => line.trim())
    .map((line) => `# ${line.replace(/[\r\n]+/g, " ")}`);
  const lines = [...comments, ...yamlLines(value)];
  return lines.join("\n") + "\n";
}

type ClashProxyEntry = {
  endpointId: string;
  name: string;
  proxy: { [key: string]: YamlValue };
};

type SkippedEndpoint = {
  endpointId: string;
  reason: string;
};

/** Name of the group that measures the latency of every proxy. */
const AUTO_GROUP = "⚡ Авто · по пингу";
/** Name of the group that keeps the panel's own order of preference. */
const FALLBACK_GROUP = "🛟 Резерв · по порядку";
/** Name of the group the rules point at. */
const SELECT_GROUP = "🔀 Все серверы";

/** Public name of the product the subscription belongs to. */
const PRODUCT_NAME = "BezVPN";

/**
 * Build the Clash proxy of one endpoint.
 *
 * The endpoint kinds mirror the Xray outbound builder: a Reality VLESS over
 * TCP, a VLESS over WebSocket, HTTPUpgrade or gRPC, and Hysteria2. An
 * endpoint whose transport Clash.Meta cannot express is reported as skipped
 * instead of being dropped silently, because a transport that disappears
 * from the file looks like a transport that never existed.
 */
function clashProxyFor(
  endpoint: Endpoint,
  uuid: string,
  secure: SecureConfig,
  name: string,
): { entry?: ClashProxyEntry; skipped?: SkippedEndpoint } {
  const query = queryConfig(endpoint);
  const skip = (reason: string): { skipped: SkippedEndpoint } => ({ skipped: { endpointId: endpoint.id, reason } });

  if (endpoint.kind === "hysteria2") {
    // The credential of the Hysteria2 inbound is the client UUID, the same
    // value the VLESS inbounds use, so one UUID covers both exits.
    const sni = stringConfig(endpoint, "sni") || query.sni || endpoint.address;
    const proxy: { [key: string]: YamlValue } = {
      name,
      type: "hysteria2",
      server: endpoint.address,
      port: endpoint.port,
      password: uuid,
      sni,
      // The Hysteria2 servers of the fleet answer ALPN h3 only.
      alpn: ["h3"],
      udp: true,
      "skip-cert-verify": false,
    };
    const obfs = stringConfig(endpoint, "obfs");
    if (obfs) {
      proxy.obfs = obfs;
      const obfsPassword = stringConfig(endpoint, "obfs_password");
      if (obfsPassword) proxy["obfs-password"] = obfsPassword;
    }
    return { entry: { endpointId: endpoint.id, name, proxy } };
  }

  if (endpoint.kind === "vless-reality") {
    const publicKey = stringConfig(endpoint, "public_key") || query.pbk;
    const shortId = stringConfig(endpoint, "short_id") || query.sid;
    if (!publicKey || !shortId) {
      return skip("не задан ключ Reality");
    }
    return {
      entry: {
        endpointId: endpoint.id,
        name,
        proxy: {
          name,
          type: "vless",
          server: endpoint.address,
          port: endpoint.port,
          uuid,
          network: "tcp",
          tls: true,
          udp: true,
          flow: stringConfig(endpoint, "flow") || query.flow || secure.defaults.flow,
          servername: stringConfig(endpoint, "sni") || query.sni || secure.defaults.sni,
          "client-fingerprint": stringConfig(endpoint, "fingerprint") || query.fp || secure.defaults.fingerprint,
          "reality-opts": { "public-key": publicKey, "short-id": shortId },
        },
      },
    };
  }

  const transport = query.type;
  if (transport === "xhttp") {
    return skip("транспорт XHTTP не поддерживается Clash.Meta");
  }
  if (transport !== "ws" && transport !== "httpupgrade" && transport !== "grpc") {
    return skip(`транспорт ${transport || endpoint.kind} не поддерживается Clash.Meta`);
  }

  const useTls = (query.security || "tls") !== "none";
  const servername = query.sni || secure.defaults.sni;
  const fingerprint = query.fp || secure.defaults.fingerprint;
  const proxy: { [key: string]: YamlValue } = {
    name,
    type: "vless",
    server: endpoint.address,
    port: endpoint.port,
    uuid,
    network: transport,
    tls: useTls,
    udp: true,
  };
  if (useTls) {
    proxy.servername = servername;
    proxy["client-fingerprint"] = fingerprint;
    // A WebSocket upgrade needs HTTP/1.1: without the ALPN the TLS
    // handshake may negotiate HTTP/2, which nginx answers with HTTP/2 and
    // the upgrade then fails. The Xray profile forces the same list.
    if (transport === "ws") {
      proxy.alpn = query.alpn ? [query.alpn] : ["http/1.1"];
    } else if (query.alpn) {
      proxy.alpn = [query.alpn];
    }
  }
  if (transport === "ws") {
    proxy["ws-opts"] = {
      path: query.path || "/",
      ...(query.host ? { headers: { Host: query.host } } : {}),
    };
  } else if (transport === "httpupgrade") {
    proxy["http-upgrade-opts"] = {
      path: query.path || "/",
      ...(query.host ? { headers: { Host: query.host } } : {}),
    };
  } else {
    proxy["grpc-opts"] = { "grpc-service-name": query.serviceName || "" };
  }
  return { entry: { endpointId: endpoint.id, name, proxy } };
}

/** Give every proxy a distinct, human readable name. */
function clashProxyNames(entries: { endpointId: string; base: string }[]): Map<string, string> {
  const used = new Set<string>();
  const names = new Map<string, string>();
  for (const item of entries) {
    let name = item.base;
    if (used.has(name)) {
      name = `${item.base} [${item.endpointId}]`;
      // Two endpoints can carry the same label, and the id suffix can run
      // into a name that is taken as well. mihomo refuses a configuration
      // with a duplicate proxy name, so the search continues until the name
      // is free.
      let counter = 2;
      while (used.has(name)) {
        name = `${item.base} [${item.endpointId} ${counter}]`;
        counter += 1;
      }
    }
    used.add(name);
    names.set(item.endpointId, name);
  }
  return names;
}

/**
 * Render the Clash.Meta subscription of one client.
 *
 * The rules keep the Russian exception the other profiles sell: the Russian
 * addresses and the Russian domains stay direct, the private ranges stay
 * direct as well, and everything else falls through to the proxy group.
 */
export function clashSubscription(
  bundle: ClientBundle,
  secure: SecureConfig,
  options: ClashSubscriptionOptions = {},
): string {
  const mode = options.mode ?? "ru";
  const publicBaseUrl = options.publicBaseUrl ?? "";
  if (mode === "ru" && !publicBaseUrl) {
    // Without the panel's own address there is nowhere to fetch the RU geo
    // pair from, and a client that cannot answer GEOIP and GEOSITE has no
    // Russian exception at all. Failing loudly beats shipping a profile
    // that quietly tunnels Russian traffic.
    throw new Error("the RU Clash mode needs the public base URL of the panel");
  }

  const endpoints = orderedSubscriptionEndpoints(bundle.endpoints);
  const names = clashProxyNames(endpoints.map((endpoint) => ({
    endpointId: endpoint.id,
    base: endpointIconName(endpoint),
  })));

  const entries: ClashProxyEntry[] = [];
  const skipped: SkippedEndpoint[] = [];
  for (const endpoint of endpoints) {
    const built = clashProxyFor(endpoint, bundle.xrayUuid, secure, names.get(endpoint.id) ?? endpoint.id);
    if (built.entry) entries.push(built.entry);
    if (built.skipped) skipped.push(built.skipped);
  }
  if (!entries.length) {
    throw new Error("client has no Clash.Meta compatible endpoints");
  }

  const proxyNames = entries.map((entry) => entry.name);
  // The Xray profile balances the same product with a leastPing balancer and
  // falls back to the most broadly supported transport when nothing probes
  // well. The latency group is the leastPing part, the fallback group is the
  // ordered part, and the panel's own ranking already keeps the QUIC
  // transports out of the first place.
  const fallbackFirst = entries.find((entry) => entry.endpointId.includes("relay"))?.name ?? entries[0].name;
  const fallbackOrder = [fallbackFirst, ...proxyNames.filter((name) => name !== fallbackFirst)];

  const groups: { [key: string]: YamlValue }[] = [
    {
      name: AUTO_GROUP,
      type: "url-test",
      proxies: proxyNames,
      url: "https://www.gstatic.com/generate_204",
      interval: 300,
      tolerance: 50,
    },
    {
      name: FALLBACK_GROUP,
      type: "fallback",
      proxies: fallbackOrder,
      url: "https://www.gstatic.com/generate_204",
      interval: 300,
    },
    {
      name: SELECT_GROUP,
      type: "select",
      proxies: [AUTO_GROUP, FALLBACK_GROUP, ...proxyNames],
    },
  ];

  const rules: string[] = [];
  if (mode === "ru") {
    // The Russian exception: the Russian addresses and the Russian domains
    // stay on the direct line, everything else falls through to the group.
    rules.push("GEOIP,RU,DIRECT");
    rules.push("GEOSITE,category-ru,DIRECT");
  }
  // The private ranges are not routable through the tunnel, and they are
  // written as plain CIDR rules so they work on a client whose geo database
  // does not carry the private category - and on a client that has no geo
  // database at all: a GEOIP rule for the private category would make the
  // whole profile depend on a geo file that the client has to download.
  for (const cidr of PRIVATE_CIDRS) {
    rules.push(`IP-CIDR,${cidr},DIRECT,no-resolve`);
  }
  rules.push(`MATCH,${SELECT_GROUP}`);

  const document: { [key: string]: YamlValue } = {
    "mixed-port": 7890,
    "allow-lan": false,
    mode: "rule",
    // IPv6 off. A network without native IPv6 cannot dial an AAAA record, and
    // mihomo prefers it as soon as the resolver returns one, so the request
    // dies instead of falling back to IPv4.
    ipv6: false,
    "log-level": "info",
    ...(mode === "ru"
      ? {
        // The RU geo pair of the panel carries exactly the categories the
        // rules above need: RU, PRIVATE and category-ru. Pointing the client
        // at it keeps the Russian exception working on a client whose own
        // geo database is outdated, and the pair is small enough to download
        // over a slow mobile line.
        //
        // geodata-mode has to be true. With false, mihomo resolves a GEOIP
        // rule against an MMDB database and ignores geox-url.geoip
        // completely: the client would pull a foreign MMDB from GitHub at
        // startup, and a client that cannot reach GitHub refuses the whole
        // profile with "can't initial GeoIP".
        "geodata-mode": true,
        // The automatic update is off on purpose. mihomo validates a geo
        // database it downloaded against the "cn" category, and the Russian
        // pair carries only RU, PRIVATE and category-ru, so the updater
        // could never accept it and would fail every cycle. The pair stays
        // fresh anyway: the same check makes mihomo treat the file as
        // outdated and re-download it from the panel on every start.
        "geo-auto-update": false,
        "geox-url": {
          geoip: ruGeoUrl(publicBaseUrl, "geoip.dat"),
          geosite: ruGeoUrl(publicBaseUrl, "geosite.dat"),
        },
      }
      : {}),
    proxies: entries.map((entry) => entry.proxy),
    "proxy-groups": groups,
    rules,
  };

  const header = [
    `${PRODUCT_NAME} · подписка Clash.Meta (mihomo)`,
    `Продукт: ${PRODUCT_NAME} — российские адреса напрямую, весь остальной трафик через VPN.`,
    `Режим: ${mode} (${mode === "ru" ? "российские адреса напрямую, остальное через VPN" : "весь трафик через VPN"})`,
    ...(mode === "ru" ? ["Geo-базы обновляются с панели: GEOIP,RU и GEOSITE,category-ru работают на любом клиенте."] : []),
    ...skipped.map((item) => `Пропущено: ${item.endpointId} — ${item.reason}`),
  ];

  return yamlDocument(document, header);
}
