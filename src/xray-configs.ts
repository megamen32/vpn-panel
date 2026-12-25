import type { DbPool } from "./db.js";
import type { SecureConfig, SecureNode } from "./secure-config.js";
import { usMultiOutbounds } from "./xray-us-outbounds.js";
import { legacyRegionalRoutePlan, nativeRegionalRoutePlan } from "./xray-regional-route-native.js";

export type XrayClient = {
  id: string;
  email?: string;
  flow?: string;
};

export async function clientsForEndpoint(pool: DbPool, endpointId: string): Promise<XrayClient[]> {
  const result = await pool.query(
    `select vc.xray_uuid::text as id, a.login as email
     from client_profiles cp
     join vpn_clients vc on vc.id = cp.client_id
     join accounts a on a.id = vc.account_id
     where cp.endpoint_id = $1 and vc.enabled = true and a.enabled = true
     order by a.login`,
    [endpointId],
  );
  return result.rows;
}

async function allEnabledClients(pool: DbPool): Promise<XrayClient[]> {
  const result = await pool.query(
    `select vc.xray_uuid::text as id, a.login as email
     from vpn_clients vc
     join accounts a on a.id = vc.account_id
     where vc.enabled = true and a.enabled = true
     order by a.login`,
  );
  return result.rows;
}

function relayClientFromConfig(
  serverConfig: Record<string, unknown>,
  defaults: SecureConfig["defaults"],
): XrayClient | undefined {
  const configured = serverConfig.relay_client as Record<string, string> | undefined;
  const id = configured?.id || (serverConfig.relay_uuid ? String(serverConfig.relay_uuid) : "");
  if (!id) return undefined;
  return {
    id,
    email: configured?.email || "ru-relay",
    flow: configured?.flow || String(serverConfig.relay_flow || defaults.flow),
  };
}

function appendUniqueClient(clients: XrayClient[], client: XrayClient | undefined): XrayClient[] {
  if (!client) return clients;
  if (clients.some((existing) => existing.id === client.id)) return clients;
  return [...clients, client];
}

function xrayUdpSniffing(): Record<string, unknown> {
  return {
    enabled: true,
    destOverride: ["http", "tls", "quic"],
    routeOnly: false,
  };
}

function clientEntry(client: XrayClient, defaultFlow: string): Record<string, string> {
  return {
    id: client.id,
    email: client.email || client.id,
    flow: client.flow || defaultFlow,
  };
}

function realityInbound(input: {
  tag: string;
  listenPort: number;
  privateKey: string;
  serverNames: string[];
  shortIds: string[];
  clients: XrayClient[];
  defaultFlow: string;
  dest: string;
  xver: number;
  listen?: string;
  sniffing?: boolean;
}): Record<string, unknown> {
  const inbound: Record<string, unknown> = {
    tag: input.tag,
    ...(input.listen ? { listen: input.listen } : {}),
    port: input.listenPort,
    protocol: "vless",
    settings: {
      clients: input.clients.map((client) => clientEntry(client, input.defaultFlow)),
      decryption: "none",
    },
    streamSettings: {
      network: "tcp",
      security: "reality",
      realitySettings: {
        show: false,
        dest: input.dest,
        xver: input.xver,
        serverNames: input.serverNames,
        privateKey: input.privateKey,
        shortIds: input.shortIds,
      },
    },
  };
  if (input.sniffing !== false) {
    inbound.sniffing = xrayUdpSniffing();
  }
  return inbound;
}

function clientSettings(clients: XrayClient[], defaultFlow?: string): Record<string, unknown> {
  return {
    clients: clients.map((client) => {
      const entry: Record<string, string> = {
        id: client.id,
        email: client.email || client.id,
      };
      if (defaultFlow) {
        entry.flow = client.flow || defaultFlow;
      }
      return entry;
    }),
    decryption: "none",
  };
}

type PathNetwork = "xhttp" | "ws" | "grpc" | "httpupgrade";

function pathInbound(input: {
  tag: string;
  port: number;
  clients: XrayClient[];
  network: PathNetwork;
  host: string;
  path: string;
  xhttpMode?: "auto" | "stream-up" | "packet-up";
  xhttpH2?: boolean;
  listen?: string;
}): Record<string, unknown> {
  let streamSettingsExtra: Record<string, unknown>;
  if (input.network === "xhttp") {
    streamSettingsExtra = {
      xhttpSettings: {
        host: input.host,
        path: input.path,
        mode: input.xhttpMode || "auto",
        ...(input.xhttpH2 === undefined ? {} : { h2: input.xhttpH2 }),
      },
    };
  } else if (input.network === "ws") {
    streamSettingsExtra = { wsSettings: { path: input.path, host: input.host } };
  } else if (input.network === "grpc") {
    streamSettingsExtra = { grpcSettings: { serviceName: input.path, multiMode: true } };
  } else {
    streamSettingsExtra = { httpupgradeSettings: { host: input.host, path: input.path } };
  }

  return {
    tag: input.tag,
    listen: input.listen || "127.0.0.1",
    port: input.port,
    protocol: "vless",
    settings: clientSettings(input.clients),
    streamSettings: {
      network: input.network,
      security: "none",
      ...(["xhttp", "ws"].includes(input.network) ? { sockopt: { trustedXForwardedFor: ["X-Forwarded-For"] } } : {}),
      ...streamSettingsExtra,
    },
    sniffing: xrayUdpSniffing(),
  };
}

function directTlsXhttpInbound(input: {
  tag: string;
  port: number;
  clients: XrayClient[];
  host: string;
  path: string;
  certFile: string;
  keyFile: string;
  mode: "stream-up" | "packet-up";
  h2: boolean;
  listen?: string;
}): Record<string, unknown> {
  return {
    tag: input.tag,
    listen: input.listen || "0.0.0.0",
    port: input.port,
    protocol: "vless",
    settings: clientSettings(input.clients),
    streamSettings: {
      network: "xhttp",
      security: "tls",
      tlsSettings: {
        certificates: [
          {
            certificateFile: input.certFile,
            keyFile: input.keyFile,
          },
        ],
        alpn: ["h2", "http/1.1"],
      },
      // Xray 26.6 requires a non-empty trust marker for HTTP transports.
      // NUL is not a valid HTTP header name, so no direct client can satisfy it
      // and therefore no client-supplied XFF can replace the peer address.
      sockopt: { trustedXForwardedFor: ["\u0000"] },
      xhttpSettings: {
        host: input.host,
        path: input.path,
        mode: input.mode,
        h2: input.h2,
      },
    },
    sniffing: xrayUdpSniffing(),
  };
}

function endpointNode(secure: SecureConfig, endpointId: string): SecureNode | undefined {
  return secure.nodes.find((node) => node.id === endpointId && node.enabled);
}

export async function deServerConfig(pool: DbPool, secure: SecureConfig): Promise<Record<string, unknown>> {
  const defaults = secure.defaults;
  const serverConfig = secure.server_configs.de || {};
  const relayClient = relayClientFromConfig(serverConfig, defaults);
  const clients = appendUniqueClient(await clientsForEndpoint(pool, "de-direct"), relayClient);

  const inbounds: Array<Record<string, unknown>> = [
    realityInbound({
      tag: "de-reality",
      listenPort: Number(serverConfig.listen_port || 23443),
      privateKey: String(serverConfig.private_key || ""),
      serverNames: (serverConfig.server_names as string[] | undefined) || [defaults.sni],
      shortIds: (serverConfig.short_ids as string[] | undefined) || [],
      clients,
      defaultFlow: defaults.flow,
      dest: String(serverConfig.dest || "127.0.0.1:8443"),
      xver: Number(serverConfig.xver || 0),
    }),
  ];

  const xhttpNode = endpointNode(secure, "de-xhttp");
  if (xhttpNode) {
    const xhttpClients = appendUniqueClient(await clientsForEndpoint(pool, "de-xhttp"), relayClient);
    inbounds.push(
      pathInbound({
        tag: "de-xhttp",
        port: Number((serverConfig.xhttp_listen_port as number | undefined) || 20080),
        clients: xhttpClients,
        network: "xhttp",
        host: xhttpNode.address,
        path: String(xhttpNode.query?.path || "/xhttp"),
      }),
    );
  }

  const cdnNode = endpointNode(secure, "de-cdn");
  if (cdnNode) {
    const cdnClients = appendUniqueClient(await clientsForEndpoint(pool, "de-cdn"), relayClient);
    inbounds.push(
      pathInbound({
        tag: "de-cdn",
        port: Number((serverConfig.cdn_listen_port as number | undefined) || 20081),
        clients: cdnClients,
        network: "ws",
        host: cdnNode.address,
        path: String(cdnNode.query?.path || "/cdn-ws"),
      }),
    );
  }

  const cdn2Node = endpointNode(secure, "de-cdn2");
  if (cdn2Node) {
    const cdn2Clients = appendUniqueClient(await clientsForEndpoint(pool, "de-cdn2"), relayClient);
    inbounds.push(
      pathInbound({
        tag: "de-cdn2",
        port: Number((serverConfig.cdn2_listen_port as number | undefined) || 20084),
        clients: cdn2Clients,
        network: "ws",
        host: cdn2Node.address,
        path: String(cdn2Node.query?.path || "/cdn2-ws"),
      }),
    );
  }

  const grpcNode = endpointNode(secure, "de-grpc");
  if (grpcNode) {
    const grpcClients = appendUniqueClient(await clientsForEndpoint(pool, "de-grpc"), relayClient);
    inbounds.push(
      pathInbound({
        tag: "de-grpc",
        port: Number((serverConfig.grpc_listen_port as number | undefined) || 20082),
        clients: grpcClients,
        network: "grpc",
        host: grpcNode.address,
        path: String(grpcNode.query?.serviceName || "/grpc"),
      }),
    );
  }

  const hupNode = endpointNode(secure, "de-httpupgrade");
  if (hupNode) {
    const hupClients = appendUniqueClient(await clientsForEndpoint(pool, "de-httpupgrade"), relayClient);
    inbounds.push(
      pathInbound({
        tag: "de-httpupgrade",
        port: Number((serverConfig.httpupgrade_listen_port as number | undefined) || 20083),
        clients: hupClients,
        network: "httpupgrade",
        host: hupNode.address,
        path: String(hupNode.query?.path || "/hup"),
      }),
    );
  }

  // API inbound for xray stats/management
  const apiPort = Number(serverConfig.api_port || 10085);
  inbounds.push({
    tag: "api",
    listen: "127.0.0.1",
    port: apiPort,
    protocol: "dokodemo-door",
    settings: { address: "" },
  });

  // Direct WS endpoint (no CloudFlare CDN, sing-box compatible)
  const directWsNode = endpointNode(secure, "de-direct-ws");
  if (directWsNode) {
    const directWsClients = appendUniqueClient(await clientsForEndpoint(pool, "de-direct-ws"), relayClient);
    inbounds.push(
      pathInbound({
        tag: "de-direct-ws",
        port: Number((serverConfig.direct_ws_listen_port as number | undefined) || 20085),
        clients: directWsClients,
        network: "ws",
        host: directWsNode.address,
        path: String(directWsNode.query?.path || "/direct-ws"),
      }),
    );
  }

  // Direct XHTTP H2 (stream-up H2) endpoint on public port, no nginx needed.
  // Terminates TLS directly at Xray using the Let's Encrypt cert for vpn2.
  const xhttpH2Node = endpointNode(secure, "de-xhttp-h2");
  if (xhttpH2Node) {
    const xhttpH2Clients = appendUniqueClient(await clientsForEndpoint(pool, "de-xhttp-h2"), relayClient);
    inbounds.push(
      directTlsXhttpInbound({
        tag: "de-xhttp-h2",
        port: Number((serverConfig.xhttp_h2_listen_port as number | undefined) || 28443),
        clients: xhttpH2Clients,
        host: xhttpH2Node.address,
        path: String(xhttpH2Node.query?.path || "/xhttp-h2"),
        certFile: String(
          serverConfig.xhttp_h2_cert || "/etc/letsencrypt/live/vpn2.example.com/fullchain.pem",
        ),
        keyFile: String(
          serverConfig.xhttp_h2_key || "/etc/letsencrypt/live/vpn2.example.com/privkey.pem",
        ),
        mode: "stream-up",
        h2: true,
      }),
    );
  }

  return {
    log: { loglevel: "warning" },
    inbounds,
    outbounds: [
      { tag: "direct", protocol: "freedom" },
      { tag: "block", protocol: "blackhole" },
    ],
    api: {
      services: ["HandlerService", "StatsService"],
      tag: "api",
    },
    stats: {},
    policy: {
      levels: {
        "0": {
          statsUserUplink: true,
          statsUserDownlink: true,
          statsUserOnline: true,
        },
      },
      system: {
        statsInboundUplink: true,
        statsInboundDownlink: true,
        statsOutboundUplink: true,
        statsOutboundDownlink: true,
      },
    },
    routing: {
      rules: [
        {
          type: "field",
          inboundTag: ["api"],
          outboundTag: "api",
        },
      ],
    },
  };
}

export async function usServerConfig(pool: DbPool, secure: SecureConfig): Promise<Record<string, unknown>> {
  const defaults = secure.defaults;
  const serverConfig = secure.server_configs.us || {};
  const ruRelayConfig = { ...(secure.server_configs.ru || {}), ...(secure.server_configs["ru-combined"] || {}) };
  const relayClient = relayClientFromConfig(serverConfig, defaults) || relayClientFromConfig(ruRelayConfig, defaults);
  const inbounds: Array<Record<string, unknown>> = [];

  // All VUSA transports share one client set. Separate profile queries caused
  // healthy listeners to reject probes whenever endpoint assignments drifted.
  // VUSA deliberately mirrors the complete active VPN2 user set. Endpoint
  // profile drift must never produce different UUID lists between transports.
  const clients = appendUniqueClient(await allEnabledClients(pool), relayClient);

  const usRealityNode = endpointNode(secure, "us-reality");
  if (usRealityNode) {
    inbounds.push(
      realityInbound({
        tag: "us-reality",
        listen: String(serverConfig.listen_address || "127.0.0.1"),
        listenPort: Number(serverConfig.listen_port || 23443),
        privateKey: String(serverConfig.private_key || ""),
        serverNames: (serverConfig.server_names as string[] | undefined) || ["www.google.com", "google.com"],
        shortIds: (serverConfig.short_ids as string[] | undefined) || [],
        clients,
        defaultFlow: defaults.flow,
        dest: String(serverConfig.dest || "www.google.com:443"),
        xver: Number(serverConfig.xver ?? 0),
      }),
    );
  }

  const usCdnNode = endpointNode(secure, "us-cdn");
  if (usCdnNode) {
    inbounds.push(pathInbound({
      tag: "us-cdn",
      port: Number((serverConfig.cdn_listen_port as number | undefined) || 20081),
      clients,
      network: "ws",
      host: usCdnNode.address,
      path: String(usCdnNode.query?.path || "/cdn-ws"),
    }));
  }

  const usHupNode = endpointNode(secure, "us-httpupgrade");
  if (usHupNode) {
    inbounds.push(pathInbound({
      tag: "us-httpupgrade",
      port: Number((serverConfig.httpupgrade_listen_port as number | undefined) || 20083),
      clients,
      network: "httpupgrade",
      host: usHupNode.address,
      path: String(usHupNode.query?.path || "/hup"),
    }));
  }

  const usCdn2Node = endpointNode(secure, "us-cdn2");
  if (usCdn2Node) {
    inbounds.push(pathInbound({
      tag: "us-cdn2",
      port: Number((serverConfig.cdn2_listen_port as number | undefined) || 20084),
      clients,
      network: "ws",
      host: usCdn2Node.address,
      path: String(usCdn2Node.query?.path || "/cdn2-ws"),
    }));
  }

  const usDirectWsNode = endpointNode(secure, "us-direct-ws");
  if (usDirectWsNode) {
    inbounds.push(
      pathInbound({
        tag: "us-direct-ws",
        port: Number((serverConfig.direct_ws_listen_port as number | undefined) || 20085),
        clients,
        network: "ws",
        host: usDirectWsNode.address,
        path: String(usDirectWsNode.query?.path || "/direct-ws"),
      }),
    );
  }

  // The high-port listener is a last-resort route, not the primary mobile path.
  const usXhttpH2Node = endpointNode(secure, "us-xhttp-h2");
  if (usXhttpH2Node) {
    inbounds.push(
      directTlsXhttpInbound({
        tag: "us-xhttp-h2",
        port: Number((serverConfig.xhttp_h2_listen_port as number | undefined) || 28443),
        clients,
        host: usXhttpH2Node.address,
        path: String(usXhttpH2Node.query?.path || "/xhttp-h2"),
        certFile: String(
          serverConfig.xhttp_h2_cert || "/etc/letsencrypt/live/vusa.example.com/fullchain.pem",
        ),
        keyFile: String(
          serverConfig.xhttp_h2_key || "/etc/letsencrypt/live/vusa.example.com/privkey.pem",
        ),
        mode: "stream-up",
        h2: true,
      }),
    );
  }

  const apiPort = Number(serverConfig.api_port || 10085);
  inbounds.push({
    tag: "api",
    listen: "127.0.0.1",
    port: apiPort,
    protocol: "dokodemo-door",
    settings: { address: "" },
  });

  return {
    log: { access: "none", error: "none", loglevel: "none", dnsLog: false },
    inbounds,
    outbounds: [
      { tag: "direct", protocol: "freedom" },
      { tag: "block", protocol: "blackhole" },
    ],
    api: {
      services: ["HandlerService", "StatsService"],
      tag: "api",
    },
    stats: {},
    policy: {
      levels: {
        "0": {
          statsUserUplink: true,
          statsUserDownlink: true,
          statsUserOnline: true,
        },
      },
      system: {
        statsInboundUplink: true,
        statsInboundDownlink: true,
        statsOutboundUplink: true,
        statsOutboundDownlink: true,
      },
    },
    routing: {
      rules: [
        { type: "field", inboundTag: ["api"], outboundTag: "api" },
      ],
    },
  };
}

type RelayMode = "smart" | "full";

type RelayConfigInput = {
  endpointId: string;
  tag: string;
  listenPort: number;
  mode: RelayMode;
  balancerTag?: "de-auto" | "us-auto" | "fi-auto";
  outboundTag?: string;
};

type DeOutboundTransport = "reality" | "xhttp" | "xhttp-h2" | "ws" | "grpc" | "httpupgrade";

// Production selectors contain only independently useful routes. Deprecated or
// repeatedly failing transports remain available as diagnostics, but probing
// them inside every relay caused noisy flapping and bad leastPing selections.
// HTTPUpgrade is first so a cold observatory has a known-good, public-443
// fallback. XHTTP currently stalls under fresh streams and must remain a
// diagnostic transport until that is fixed upstream.
const RELAY_TRANSPORTS: DeOutboundTransport[] = ["httpupgrade", "ws", "reality"];

const CANONICAL_RELAY_CONNECT_ADDRESSES: Record<string, string> = {
  "vpn2.example.com": "192.0.2.15",
  "vd.example.com": "192.0.2.15",
};

function deOutboundBase(
  serverConfig: Record<string, unknown>,
  defaults: SecureConfig["defaults"],
  transport: DeOutboundTransport,
  tag: string,
  fingerprintOverride?: string,
): Record<string, unknown> {
  const serverName = String(serverConfig.de_server_name || serverConfig.de_address || "vpn2.example.com");
  const address = String(
    serverConfig.de_connect_address || CANONICAL_RELAY_CONNECT_ADDRESSES[serverName] || serverName,
  );
  const uuid = String(serverConfig.relay_uuid || "");
  const fingerprint = fingerprintOverride || String(serverConfig.de_fingerprint || defaults.fingerprint);

  const base: Record<string, unknown> = {
    tag,
    protocol: "vless",
    settings: {
      vnext: [
        {
          address,
          port: Number(transport === "reality" ? (serverConfig.de_reality_port || 443) : 443),
          users: [
            {
              id: uuid,
              encryption: "none",
              ...(transport === "reality" ? { flow: String(serverConfig.relay_flow || defaults.flow) } : {}),
            },
          ],
        },
      ],
    },
  };

  if (transport === "reality") {
    return {
      ...base,
      streamSettings: {
        network: "tcp",
        security: "reality",
        realitySettings: {
          serverName: String(serverConfig.de_sni || defaults.sni),
          fingerprint,
          publicKey: String(serverConfig.de_public_key || ""),
          shortId: String(serverConfig.de_short_id || ""),
        },
      },
    };
  }

  if (transport === "xhttp") {
    return {
      ...base,
      streamSettings: {
        network: "xhttp",
        security: "tls",
        tlsSettings: { serverName, fingerprint },
        xhttpSettings: {
          host: serverName,
          path: String(serverConfig.de_xhttp_path || serverConfig.de_path || "/xhttp"),
          mode: String(serverConfig.de_mode || "auto"),
          h2: false,
        },
      },
    };
  }

  if (transport === "xhttp-h2") {
    return {
      ...base,
      settings: {
        vnext: [
          {
            address,
            port: Number(serverConfig.de_xhttp_h2_port || 28443),
            users: [{ id: uuid, encryption: "none" }],
          },
        ],
      },
      streamSettings: {
        network: "xhttp",
        security: "tls",
        tlsSettings: {
          serverName,
          fingerprint,
          alpn: ["h2"],
        },
        xhttpSettings: {
          host: serverName,
          path: String(serverConfig.de_xhttp_h2_path || "/xhttp-h2"),
          mode: "stream-up",
          h2: true,
        },
      },
    };
  }

  if (transport === "ws") {
    return {
      ...base,
      streamSettings: {
        network: "ws",
        security: "tls",
        tlsSettings: { serverName, fingerprint, alpn: ["http/1.1"] },
        wsSettings: {
          path: String(serverConfig.de_ws_path || "/direct-ws"),
          host: serverName,
        },
      },
    };
  }

  if (transport === "grpc") {
    return {
      ...base,
      streamSettings: {
        network: "grpc",
        security: "tls",
        tlsSettings: { serverName, fingerprint },
        grpcSettings: {
          serviceName: String(serverConfig.de_grpc_path || serverConfig.de_path || "/grpc"),
          multiMode: true,
        },
      },
    };
  }

  if (transport === "httpupgrade") {
    return {
      ...base,
      streamSettings: {
        network: "httpupgrade",
        security: "tls",
        tlsSettings: { serverName, fingerprint },
        httpupgradeSettings: {
          // The backend's HTTP Host contract can differ from its TLS certificate SNI.
          host: String(serverConfig.de_hup_host || serverName),
          path: String(serverConfig.de_hup_path || serverConfig.de_path || "/hup"),
        },
      },
    };
  }

  return base;
}

function deOutbound(serverConfig: Record<string, unknown>, defaults: SecureConfig["defaults"]): Record<string, unknown> {
  const transport = String(serverConfig.de_transport || "reality") as DeOutboundTransport;
  return deOutboundBase(serverConfig, defaults, transport, "to-de");
}

const REALITY_FINGERPRINTS = ["firefox"] as const;

/** Generate multiple DE outbounds for relay auto-selection + balancer config */
function deMultiOutbounds(
  serverConfig: Record<string, unknown>,
  defaults: SecureConfig["defaults"],
): { outbounds: Record<string, unknown>[]; balancerTags: string[] } {
  const outbounds: Record<string, unknown>[] = [];
  const balancerTags: string[] = [];

  for (const transport of RELAY_TRANSPORTS) {
    if (transport === "reality") {
      // Generate one outbound per fingerprint variant for Reality
      for (const fp of REALITY_FINGERPRINTS) {
        const tag = `to-de-reality-${fp}`;
        outbounds.push(deOutboundBase(serverConfig, defaults, transport, tag, fp));
        balancerTags.push(tag);
      }
    } else {
      const tag = `to-de-${transport}`;
      outbounds.push(deOutboundBase(serverConfig, defaults, transport, tag));
      balancerTags.push(tag);
    }
  }

  return { outbounds, balancerTags };
}

/** A pinned regional HY2 hop; credentials stay in the private server config. */
function regionalHysteriaOutbound(
  serverConfig: Record<string, unknown>,
  region: "fi" | "us",
): Record<string, unknown> {
  const auth = String(serverConfig[`${region}_hysteria_auth`] || "");
  if (!auth) throw new Error(`${region} HY2 auth is required`);
  const serverName = String(serverConfig[`${region}_hysteria_sni`] ||
    (region === "fi" ? "fi-vpn.example.com" : "vusa.example.com"));
  const address = String(serverConfig[`${region}_connect_address`] || serverConfig[`${region}_address`] || "");
  if (!address) throw new Error(`${region} HY2 address is required`);
  return {
    tag: `to-${region}-hysteria2`, protocol: "hysteria",
    settings: { version: 2, address, port: Number(serverConfig[`${region}_hysteria_port`] || 24443) },
    streamSettings: {
      network: "hysteria", security: "tls",
      tlsSettings: { serverName, alpn: ["h3"] },
      hysteriaSettings: { version: 2, auth },
    },
  };
}

/** A dedicated RU → Helsinki Reality hop, retained as the default/rollback. */
function fiRealityOutbound(
  serverConfig: Record<string, unknown>,
  defaults: SecureConfig["defaults"],
): Record<string, unknown> | null {
  const relayUuid = String(serverConfig.fi_relay_uuid || "");
  const publicKey = String(serverConfig.fi_public_key || "");
  const shortId = String(serverConfig.fi_short_id || "");
  const address = String(serverConfig.fi_connect_address || serverConfig.fi_address || "");
  if (!relayUuid || !publicKey || !shortId || !address) return null;
  return {
    tag: "to-fi-reality",
    protocol: "vless",
    settings: {
      vnext: [{
        address,
        port: Number(serverConfig.fi_port || 443),
        users: [{ id: relayUuid, encryption: "none", flow: String(serverConfig.fi_flow || defaults.flow) }],
      }],
    },
    streamSettings: {
      network: "tcp",
      security: "reality",
      realitySettings: {
        serverName: String(serverConfig.fi_sni || "www.google.com"),
        fingerprint: String(serverConfig.fi_fingerprint || defaults.fingerprint),
        publicKey,
        shortId,
      },
    },
  };
}

/** A regional exit must never dial the public ingress for that same relay. */
function assertFiExitIsNotRelayIngress(secure: SecureConfig, outbound: Record<string, unknown> | null): void {
  if (!outbound || outbound.protocol !== "vless") return;
  const settings = outbound.settings as { vnext: Array<{ address: string; port: number }> };
  const stream = outbound.streamSettings as { realitySettings: { serverName: string } };
  const destination = settings.vnext[0];
  const normalize = (value: string) => value.toLowerCase().replace(/\.$/, "");
  for (const node of secure.nodes.filter((candidate) => candidate.id === "fi-helsinki-relay")) {
    if (normalize(destination.address) === normalize(node.address) &&
        destination.port === node.port &&
        normalize(stream.realitySettings.serverName) === normalize(node.sni || secure.defaults.sni)) {
      throw new Error("FI exit points to its own public relay ingress");
    }
  }
}

async function ruRelayInbound(
  pool: DbPool,
  secure: SecureConfig,
  serverConfig: Record<string, unknown>,
  input: RelayConfigInput,
): Promise<Record<string, unknown>> {
  let clients = await clientsForEndpoint(pool, input.endpointId);
  if (input.endpointId === "fi-helsinki-relay" && serverConfig.fi_test_client) {
    const qa = serverConfig.fi_test_client as XrayClient;
    if (!qa.id || qa.email !== "pilot-s21-fi") throw new Error("Invalid FI QA client");
    clients = appendUniqueClient(clients, qa);
  }
  if (input.endpointId === "smart-us-relay" && serverConfig.telegram_proxy5_client) {
    const client = serverConfig.telegram_proxy5_client as XrayClient;
    if (!client.id || client.email !== "telegram-proxy5" || client.flow !== "xtls-rprx-vision") {
      throw new Error("Invalid Telegram Proxy5 client");
    }
    clients = appendUniqueClient(clients, client);
  }
  return realityInbound({
    tag: input.tag,
    listenPort: input.listenPort,
    privateKey: String(serverConfig.private_key || ""),
    serverNames: (serverConfig.server_names as string[] | undefined) || [secure.defaults.sni],
    shortIds: (serverConfig.short_ids as string[] | undefined) || [],
    clients,
    defaultFlow: secure.defaults.flow,
    dest: String(serverConfig.dest || "127.0.0.1:8443"),
    xver: Number(serverConfig.xver || 0),
    sniffing: true,
  });
}

function ruRelayRules(input: RelayConfigInput): Array<Record<string, unknown>> {
  const finalTarget = input.outboundTag
    ? { outboundTag: input.outboundTag }
    : { balancerTag: input.balancerTag };
  if (input.mode === "full") {
    return [{ type: "field", inboundTag: [input.tag], network: "tcp,udp", ...finalTarget }];
  }
  return [
    { type: "field", inboundTag: [input.tag], ip: ["geoip:private"], outboundTag: "direct-ru" },
    { type: "field", inboundTag: [input.tag], domain: ["geosite:ru-inside"], outboundTag: "direct-ru" },
    { type: "field", inboundTag: [input.tag], ip: ["geoip:ru"], outboundTag: "direct-ru" },
    { type: "field", inboundTag: [input.tag], network: "tcp,udp", ...finalTarget },
  ];
}

// Higher priority than Smart geo/IP direct exceptions, but only for the
// HTTPS throughput origin. Reuse the effective TCP VPN egress (including
// configured regional overrides), never the direct fallback.
function withRelayThroughputRoute(
  relay: RelayConfigInput,
  rules: Array<Record<string, unknown>>,
): Array<Record<string, unknown>> {
  if (relay.mode !== "smart") return rules;
  const tcp = rules.find((rule) => typeof rule.network === "string" && rule.network.split(",").includes("tcp"));
  const target = typeof tcp?.outboundTag === "string" && tcp.outboundTag !== "direct-ru" && tcp.outboundTag !== "direct"
    ? { outboundTag: tcp.outboundTag }
    : typeof tcp?.balancerTag === "string" && !tcp.outboundTag
      ? { balancerTag: tcp.balancerTag }
      : { outboundTag: "block" };
  return [{ type: "field", inboundTag: [relay.tag], network: "tcp", port: "443",
    domain: ["full:speed.cloudflare.com"], ...target }, ...rules];
}

function relayConfigInput(
  endpointId: string,
  listenPort: number,
  mode: RelayMode,
  region: "de" | "us" | "fi",
  outboundTag?: string,
): RelayConfigInput {
  if (outboundTag) return { endpointId, tag: endpointId, listenPort, mode, outboundTag };
  if (region === "fi") {
    return { endpointId, tag: endpointId, listenPort, mode, outboundTag: "to-fi-reality" };
  }
  return {
    endpointId,
    tag: endpointId,
    listenPort,
    mode,
    balancerTag: `${region}-auto`,
  };
}

const SMART_AIVPN_TAG = "to-fi-aivpn";
const PROXY5_AUTO_US_TAG = "to-us-proxy5-auto";

/** Tailscale's CGNAT address block; never publish an unrelated LAN/public IP. */
function tailnetAddress(raw: unknown, name: string): string | null {
  if (raw === undefined || raw === "") return null;
  if (typeof raw !== "string" || !/^(?:\d{1,3}\.){3}\d{1,3}$/.test(raw)) {
    throw new Error(`${name} must be a valid Tailscale IPv4 address`);
  }
  const octets = raw.split(".");
  if (octets.some((part) => part.length > 1 && part.startsWith("0"))) {
    throw new Error(`${name} must be canonical Tailscale IPv4`);
  }
  const parts = octets.map(Number);
  if (parts.some((n) => n < 0 || n > 255) || parts[0] !== 100 || parts[1] < 64 || parts[1] > 127) {
    throw new Error(`${name} must be within Tailscale IPv4 100.64.0.0/10`);
  }
  return raw;
}

/** Clone the same authenticated VPS outbound, changing only its dial address. */
function tailnetClone(base: Record<string, unknown>, address: string, tag: string): Record<string, unknown> {
  const clone = structuredClone(base);
  clone.tag = tag;
  const settings = clone.settings as Record<string, unknown>;
  if (Array.isArray(settings.vnext)) {
    const first = settings.vnext[0] as Record<string, unknown> | undefined;
    if (!first) throw new Error("Tailnet VLESS outbound has no server");
    first.address = address;
  } else if (typeof settings.address === "string") {
    settings.address = address;
  } else {
    throw new Error("Unsupported Tailnet upstream protocol");
  }
  return clone;
}


/** Preserve the final country's transport/auth, changing only its TCP dial path. */
function smartAivpnOutbound(outbound: Record<string, unknown>, tag: string): Record<string, unknown> {
  const clone = structuredClone(outbound);
  const streamSettings = (clone.streamSettings || {}) as Record<string, unknown>;
  clone.tag = tag;
  clone.streamSettings = {
    ...streamSettings,
    sockopt: { ...(streamSettings.sockopt as Record<string, unknown> | undefined), dialerProxy: SMART_AIVPN_TAG },
  };
  return clone;
}

type XrayRegionalPlannerOptions = { plannerBinary?: string };

/** Generate the canonical four relay profiles with strict country affinity. */
export async function regionalRelayServerConfig(
  pool: DbPool, secure: SecureConfig,
  { plannerBinary }: XrayRegionalPlannerOptions = { plannerBinary: process.env.BEZ_XRAY_REGIONAL_PLAN_BIN },
): Promise<Record<string, unknown>> {
  // These host-local options must not be inherited from the legacy RU config.
  const regionalConfig = secure.server_configs["regional-relays"] || {};
  for (const key of ["smart_aivpn_enabled", "smart_aivpn_us_udp", "proxy5_us_auto_enabled", "tailscale_autoheal_enabled", "geo_auto_enabled"] as const) {
    if (Object.hasOwn(regionalConfig, key) && typeof regionalConfig[key] !== "boolean") {
      throw new Error(`regional-relays.${key} must be a boolean`);
    }
  }
  const smartAivpnEnabled = regionalConfig.smart_aivpn_enabled === true;
  const smartAivpnUsUdp = regionalConfig.smart_aivpn_us_udp === true;
  const proxy5UsAutoEnabled = regionalConfig.proxy5_us_auto_enabled === true;
  const geoAutoEnabled = regionalConfig.geo_auto_enabled === true;
  const tailnetEnabled = regionalConfig.tailscale_autoheal_enabled === true;
  const serverConfig = { ...(secure.server_configs.ru || {}), ...(secure.server_configs["regional-relays"] || {}) };
  const fiOutbound = serverConfig.fi_transport === "hysteria2"
    ? regionalHysteriaOutbound(serverConfig, "fi") : fiRealityOutbound(serverConfig, secure.defaults);
  assertFiExitIsNotRelayIngress(secure, fiOutbound);
  // SSH SOCKS only transports TCP; authenticated VLESS carries the inner UDP.
  const fiDialerPort = serverConfig.fi_tcp_dialer_socks_port;
  let fiTcpDialer: Record<string, unknown> | null = null;
  if (fiDialerPort !== undefined && fiDialerPort !== "") {
    const port = Number(fiDialerPort);
    if ((typeof fiDialerPort !== "number" && typeof fiDialerPort !== "string") ||
        (typeof fiDialerPort === "string" && !/^\d+$/.test(fiDialerPort)) ||
        !Number.isInteger(port) || port < 1 || port > 65535) {
      throw new Error("FI TCP dialer SOCKS port must be an integer from 1 to 65535");
    }
    if (!fiOutbound || fiOutbound.protocol !== "vless") {
      throw new Error("FI TCP dialer requires a VLESS Reality outbound");
    }
    const stream = fiOutbound.streamSettings as Record<string, unknown>;
    stream.sockopt = { ...(stream.sockopt as Record<string, unknown> | undefined), dialerProxy: "to-fi-ssh-dialer" };
    fiTcpDialer = {
      tag: "to-fi-ssh-dialer", protocol: "socks",
      settings: { servers: [{ address: "127.0.0.1", port }] },
    };
  }
  const usHysteria = serverConfig.us_transport === "hysteria2"
    ? regionalHysteriaOutbound(serverConfig, "us") : null;
  const deTsAddress = tailnetEnabled ? tailnetAddress(serverConfig.de_tailscale_address, "de_tailscale_address") : null;
  const fiTsAddress = tailnetEnabled ? tailnetAddress(serverConfig.fi_tailscale_address, "fi_tailscale_address") : null;
  const usTsAddress = tailnetEnabled ? tailnetAddress(serverConfig.us_tailscale_address, "us_tailscale_address") : null;
  if (tailnetEnabled && !deTsAddress && !fiTsAddress && !usTsAddress) {
    throw new Error("Tailscale autoheal needs at least one configured tailnet address");
  }
  const usTcpSocksAddress = serverConfig.us_tcp_socks_address;
  let usTcpSocks: Record<string, unknown> | null = null;
  if (usTcpSocksAddress !== undefined && usTcpSocksAddress !== "") {
    if (typeof usTcpSocksAddress !== "string" || !usTcpSocksAddress.trim() || /\s/.test(usTcpSocksAddress.trim())) {
      throw new Error("US TCP SOCKS address must be a non-empty host");
    }
    if (!fiOutbound || !usHysteria) throw new Error("US TCP SOCKS requires a FIN outbound and US HY2");
    const configuredPort = serverConfig.us_tcp_socks_port === undefined ? 1085 : serverConfig.us_tcp_socks_port;
    const port = Number(configuredPort);
    if ((typeof configuredPort !== "number" && typeof configuredPort !== "string") ||
        (typeof configuredPort === "string" && !/^\d+$/.test(configuredPort)) ||
        !Number.isInteger(port) || port < 1 || port > 65535) {
      throw new Error("US TCP SOCKS port must be an integer from 1 to 65535");
    }
    usTcpSocks = {
      tag: "to-us-socks-via-fi", protocol: "socks",
      settings: { servers: [{ address: usTcpSocksAddress.trim(), port }] },
      streamSettings: { network: "tcp", security: "none", sockopt: { dialerProxy: fiOutbound.tag } },
    };
  }
  const relays = [
    relayConfigInput("full-de-relay", Number(serverConfig.full_de_listen_port || 23444), "full", "de"),
    relayConfigInput("smart-de-relay", Number(serverConfig.smart_de_listen_port || 23445), "smart", "de"),
    relayConfigInput("full-us-relay", Number(serverConfig.full_us_listen_port || 23446), "full", "us", usTsAddress ? undefined : usHysteria?.tag as string | undefined),
    relayConfigInput("smart-us-relay", Number(serverConfig.smart_us_listen_port || 23447), "smart", "us", usTsAddress ? undefined : usHysteria?.tag as string | undefined),
    ...(fiOutbound ? [fiTsAddress
      ? { endpointId: "fi-helsinki-relay", tag: "fi-helsinki-relay",
          listenPort: Number(serverConfig.fi_listen_port || 23448), mode: "full" as const, balancerTag: "fi-auto" as const }
      : relayConfigInput("fi-helsinki-relay", Number(serverConfig.fi_listen_port || 23448), "full", "fi", fiOutbound.tag as string)] : []),
  ];
  const de = deMultiOutbounds(serverConfig, secure.defaults);
  const us = usHysteria ? { outbounds: [usHysteria], balancerTags: [] as string[] } : usMultiOutbounds(serverConfig, secure.defaults);
  // Alternate overlay paths stay inside the same exit country. No extra US hop.
  // Xray's existing leastPing observatory switches without restarting the process.
  const tailnetOutbounds: Record<string, unknown>[] = [];
  const tailnetProbeTags: string[] = [];
  let deTailnetTag: string | null = null;
  let fiTailnetTag: string | null = null;
  let usTailnetTag: string | null = null;
  if (deTsAddress) {
    const publicDe = de.outbounds.find((x) => x.tag === "to-de-httpupgrade");
    if (!publicDe) throw new Error("DE HTTPUpgrade outbound is missing");
    deTailnetTag = "to-de-httpupgrade-tailnet";
    tailnetOutbounds.push(tailnetClone(publicDe, deTsAddress, deTailnetTag));
    de.balancerTags.push(deTailnetTag);
    tailnetProbeTags.push(deTailnetTag);
  }
  if (fiTsAddress) {
    const alternate = fiRealityOutbound({ ...serverConfig, fi_connect_address: fiTsAddress }, secure.defaults);
    if (!fiOutbound || !alternate) throw new Error("FI Reality credentials are required for tailnet fallback");
    fiTailnetTag = "to-fi-reality-tailnet";
    alternate.tag = fiTailnetTag;
    tailnetOutbounds.push(alternate);
    tailnetProbeTags.push(fiTailnetTag, fiOutbound.tag as string);
  }
  if (usTsAddress) {
    const usPrimary = usHysteria || us.outbounds.find((x) => x.tag === "to-us-cdn2");
    if (!usPrimary) throw new Error("US CDN2/HY2 outbound is missing");
    usTailnetTag = usHysteria ? "to-us-hysteria2-tailnet" : "to-us-cdn2-tailnet";
    tailnetOutbounds.push(tailnetClone(usPrimary, usTsAddress, usTailnetTag));
    us.balancerTags.push(...(usHysteria ? [usHysteria.tag as string] : []), usTailnetTag);
    tailnetProbeTags.push(usTailnetTag);
  }
  const smartOutbounds: Record<string, unknown>[] = [];
  if (geoAutoEnabled) {
    for (const [region, port] of [["us", 21180], ["de", 21184], ["fi", 21186]] as const) {
      smartOutbounds.push({
        tag: "to-" + region + "-geo-auto", protocol: "socks",
        settings: { servers: [{ address: "127.0.0.1", port }] },
      });
    }
  }
  // Proxy5 AUTO is a *local* verified-US TCP egress; it never needs FIN/VUSA.
  // Its own daemon rejects missing health and non-US exits, rather than leaking
  // the traffic to a stale or mislabeled country route.
  if (proxy5UsAutoEnabled) {
    smartOutbounds.push({
      tag: PROXY5_AUTO_US_TAG, protocol: "socks",
      settings: { servers: [{ address: "127.0.0.1", port: 21180 }] },
    });
  }
  if (smartAivpnEnabled) {
    if (!usTcpSocks) throw new Error("Smart AIVPN requires the existing US TCP SOCKS route");
    smartOutbounds.push({
      tag: SMART_AIVPN_TAG, protocol: "socks",
      settings: { servers: [{ address: "127.0.0.1", port: 21080 }] },
    });
    const deHttpUpgrade = de.outbounds.find((outbound) => outbound.tag === "to-de-httpupgrade");
    if (!deHttpUpgrade) throw new Error("Smart AIVPN requires the existing DE HTTPUpgrade transport");
    smartOutbounds.push(smartAivpnOutbound(deHttpUpgrade, "smart-de-httpupgrade-via-aivpn"));
    smartOutbounds.push(smartAivpnOutbound(usTcpSocks, "smart-us-socks-via-aivpn"));
    if (smartAivpnUsUdp) {
      // VLESS carries UDP inside this TCP transport. Do not enable SOCKS UDP or Mux.
      const cdn2 = usMultiOutbounds(serverConfig, secure.defaults).outbounds.find((outbound) => outbound.tag === "to-us-cdn2");
      if (!cdn2) throw new Error("Smart AIVPN US UDP requires the existing US CDN2 transport");
      smartOutbounds.push(smartAivpnOutbound(cdn2, "smart-us-cdn2-via-aivpn"));
    }
  }
  if (smartAivpnEnabled || proxy5UsAutoEnabled || geoAutoEnabled) {
    const tags = [...de.outbounds, ...us.outbounds, ...(fiOutbound ? [fiOutbound] : []), ...(fiTcpDialer ? [fiTcpDialer] : []), ...(usTcpSocks ? [usTcpSocks] : []), ...smartOutbounds]
      .map((outbound) => outbound.tag);
    if (new Set(tags).size !== tags.length) throw new Error("Duplicate regional outbound tag");
  }
  const routeFacts = {
    usTcpSocks: Boolean(usTcpSocks), proxy5: proxy5UsAutoEnabled,
    smartAivpn: smartAivpnEnabled, smartUsUdp: smartAivpnUsUdp,
  };
  const routePlan = plannerBinary === undefined
    ? legacyRegionalRoutePlan(routeFacts) : nativeRegionalRoutePlan(plannerBinary, routeFacts);
  const inbounds = await Promise.all(relays.map((relay) => ruRelayInbound(pool, secure, serverConfig, relay)));
  return {
    log: { loglevel: "warning" },
    inbounds,
    outbounds: [...de.outbounds, ...us.outbounds, ...(fiOutbound ? [fiOutbound] : []), ...(fiTcpDialer ? [fiTcpDialer] : []), ...(usTcpSocks ? [usTcpSocks] : []), ...tailnetOutbounds, { tag: "direct-ru", protocol: "freedom" }, { tag: "block", protocol: "blackhole" }, ...smartOutbounds],
    routing: {
      domainStrategy: secure.defaults.domain_strategy,
      balancers: [
        { tag: "de-auto", selector: de.balancerTags, fallbackTag: deTailnetTag || "to-de-httpupgrade", strategy: { type: "leastPing" } },
        ...(fiTailnetTag ? [{ tag: "fi-auto", selector: [fiOutbound?.tag, fiTailnetTag],
          fallbackTag: fiTailnetTag || fiOutbound?.tag, strategy: { type: "leastPing" } }] : []),
        ...(!usHysteria || usTailnetTag ? [{ tag: "us-auto", selector: us.balancerTags,
          fallbackTag: usTailnetTag || (usHysteria ? usHysteria.tag : (us.balancerTags.includes("to-us-xhttp-h2") ? "to-us-xhttp-h2" : "to-us-cdn2")),
          strategy: { type: "leastPing" } }] : []),
      ],
      rules: relays.flatMap((relay) => {
        const rules = ruRelayRules(relay);
        // Preserve Smart direct exceptions and the existing US-only UDP hop.
        const needsTcpSplit = relay.endpointId === "full-us-relay" ? routePlan.fullUsSplit
          : relay.endpointId === "smart-us-relay" && routePlan.smartUsSplit;
        const countryRules = !needsTcpSplit ? rules : rules.flatMap((rule) => rule.network === "tcp,udp" ? [
          { ...rule, network: "tcp", ...(usTcpSocks ? { outboundTag: usTcpSocks.tag } : {}) },
          { ...rule, network: "udp" },
        ] : [rule]);
        const policyRules = countryRules.map((rule) => {
          if (relay.endpointId === "smart-us-relay" && rule.network === "tcp" && routePlan.smartUsTcpOverride === "proxy5") {
            const autoRule: Record<string, unknown> = { ...rule, outboundTag: PROXY5_AUTO_US_TAG };
            delete autoRule.balancerTag;
            return autoRule;
          }
          if (relay.endpointId === "smart-de-relay" && rule.network === "tcp,udp" && routePlan.smartDeOverride) {
            const smartRule: Record<string, unknown> = { ...rule, outboundTag: "smart-de-httpupgrade-via-aivpn" };
            delete smartRule.balancerTag;
            return smartRule;
          }
          if (relay.endpointId === "smart-us-relay" && rule.network === "tcp" && routePlan.smartUsTcpOverride === "smart-aivpn") {
            return { ...rule, outboundTag: "smart-us-socks-via-aivpn" };
          }
          if (relay.endpointId === "smart-us-relay" && rule.network === "udp" && routePlan.smartUsUdpOverride) {
            return { ...rule, outboundTag: "smart-us-cdn2-via-aivpn" };
          }
          return rule;
        });
        if (!geoAutoEnabled) return withRelayThroughputRoute(relay, policyRules);
        const region = relay.endpointId === "fi-helsinki-relay" ? "fi"
          : relay.endpointId.includes("-de-relay") ? "de" : "us";
        const index = policyRules.findIndex((rule) => typeof rule.network === "string" && rule.network.split(",").includes("tcp"));
        if (index < 0) throw new Error("Regional relay has no final TCP rule");
        const tcpRule: Record<string, unknown> = { ...policyRules[index], network: "tcp", outboundTag: "to-" + region + "-geo-auto" };
        delete tcpRule.balancerTag;
        return withRelayThroughputRoute(relay, [...policyRules.slice(0, index), tcpRule, ...policyRules.slice(index)]);
      }),
    },
    observatory: {
      subjectSelector: [...new Set([...de.balancerTags.filter((tag) => !tag.endsWith("-tailnet")), ...us.balancerTags.filter((tag) => !tag.endsWith("-tailnet")), ...tailnetProbeTags])],
      probeUrl: "https://www.gstatic.com/generate_204",
      probeInterval: "30s",
    },
  };
}
/** @deprecated Use regionalRelayServerConfig; retained temporarily for the old smart-DE deployment ID. */
export async function ruServerConfig(pool: DbPool, secure: SecureConfig): Promise<Record<string, unknown>> {
  const serverConfig = { ...(secure.server_configs.ru || {}), ...(secure.server_configs["ru-smart"] || {}) };
  const smart: RelayConfigInput = {
    endpointId: "ru-smart-relay",
    tag: "ru-smart-relay",
    listenPort: Number(serverConfig.listen_port || 23445),
    mode: "smart",
    balancerTag: "de-auto",
  };
  const de = deMultiOutbounds(serverConfig, secure.defaults);
  return {
    log: { loglevel: "warning" },
    inbounds: [await ruRelayInbound(pool, secure, serverConfig, smart)],
    outbounds: [...de.outbounds, { tag: "direct-ru", protocol: "freedom" }, { tag: "block", protocol: "blackhole" }],
    routing: {
      domainStrategy: secure.defaults.domain_strategy,
      balancers: [{ tag: "de-auto", selector: de.balancerTags, strategy: { type: "leastPing" } }],
      rules: withRelayThroughputRoute(smart, ruRelayRules(smart)),
    },
    observatory: {
      subjectSelector: de.balancerTags,
      probeUrl: "https://www.gstatic.com/generate_204",
      probeInterval: "30s",
    },
  };
}

/** @deprecated Use regionalRelayServerConfig; retained temporarily for the old two-inbound DE deployment. */
export async function ruCombinedServerConfig(pool: DbPool, secure: SecureConfig): Promise<Record<string, unknown>> {
  const serverConfig = { ...(secure.server_configs.ru || {}), ...(secure.server_configs["ru-combined"] || {}) };
  const smart: RelayConfigInput = {
    endpointId: "ru-smart-relay",
    tag: "ru-smart-relay",
    listenPort: Number(serverConfig.smart_listen_port || 23445),
    mode: "smart",
    balancerTag: "de-auto",
  };
  const full: RelayConfigInput = {
    endpointId: "ru-full-relay",
    tag: "ru-full-relay",
    listenPort: Number(serverConfig.full_listen_port || 23444),
    mode: "full",
    balancerTag: "de-auto",
  };
  const de = deMultiOutbounds(serverConfig, secure.defaults);
  const [smartInbound, fullInbound] = await Promise.all([
    ruRelayInbound(pool, secure, serverConfig, smart),
    ruRelayInbound(pool, secure, serverConfig, full),
  ]);
  return {
    log: { loglevel: "warning" },
    inbounds: [fullInbound, smartInbound],
    outbounds: [...de.outbounds, { tag: "direct-ru", protocol: "freedom" }, { tag: "block", protocol: "blackhole" }],
    routing: {
      domainStrategy: secure.defaults.domain_strategy,
      balancers: [{ tag: "de-auto", selector: de.balancerTags, strategy: { type: "leastPing" } }],
      rules: [...ruRelayRules(full), ...withRelayThroughputRoute(smart, ruRelayRules(smart))],
    },
    observatory: {
      subjectSelector: de.balancerTags,
      probeUrl: "https://www.gstatic.com/generate_204",
      probeInterval: "30s",
    },
  };
}

/** @deprecated Use regionalRelayServerConfig; retained temporarily for the old full-DE deployment ID. */
export async function ruFullServerConfig(pool: DbPool, secure: SecureConfig): Promise<Record<string, unknown>> {
  const serverConfig = { ...(secure.server_configs.ru || {}), ...(secure.server_configs["ru-full"] || {}) };
  const full: RelayConfigInput = {
    endpointId: "ru-full-relay",
    tag: "ru-full-relay",
    listenPort: Number(serverConfig.listen_port || 23444),
    mode: "full",
    balancerTag: "de-auto",
  };
  const de = deMultiOutbounds(serverConfig, secure.defaults);
  return {
    log: { loglevel: "warning" },
    inbounds: [await ruRelayInbound(pool, secure, serverConfig, full)],
    outbounds: [...de.outbounds, { tag: "direct-ru", protocol: "freedom" }, { tag: "block", protocol: "blackhole" }],
    routing: {
      domainStrategy: secure.defaults.domain_strategy,
      balancers: [{ tag: "de-auto", selector: de.balancerTags, strategy: { type: "leastPing" } }],
      rules: ruRelayRules(full),
    },
    observatory: {
      subjectSelector: de.balancerTags,
      probeUrl: "https://www.gstatic.com/generate_204",
      probeInterval: "30s",
    },
  };
}

export async function serverConfig(
  pool: DbPool,
  secure: SecureConfig,
  serverId: string,
  options?: XrayRegionalPlannerOptions,
): Promise<Record<string, unknown>> {
  if (serverId === "de") return deServerConfig(pool, secure);
  if (serverId === "ru" || serverId === "ru-smart") return ruServerConfig(pool, secure);
  if (serverId === "ru-combined") return ruCombinedServerConfig(pool, secure);
  if (serverId === "ru-full") return ruFullServerConfig(pool, secure);
  if (serverId === "regional-relays") return regionalRelayServerConfig(pool, secure, options);
  if (serverId === "us") return usServerConfig(pool, secure);
  throw new Error(`unknown server config: ${serverId}`);
}
