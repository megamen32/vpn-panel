import { getInfrastructureConfig } from "./infrastructure-config.js";
import { createHash } from "node:crypto";
import { isIP } from "node:net";
import type { ClientBundle } from "./subscriptions.js";
import { VPS_REGISTRY, type VpsRegistryEntry } from "./vps-registry.js";

export type ClientRoute = {
  id: string;
  label: string;
  transport: string;
  entry: { address: string; port: number; vpsId: string | null };
  /** Configured inventory, never evidence of a current client egress. */
  declared: {
    exitVpsId: string | null;
    exitCountry: string | null;
    expectedExitIpv4: string[];
    expectedExitIpv6: string[];
    relay: boolean | null;
    /** Split TCP/UDP products must not claim one universal exit. */
    protocolScope: "tcp-primary";
  };
};

export type ClientRouteCatalog = {
  schema: 1;
  revision: string;
  routes: ClientRoute[];
};

// External TCP exits are configured independently of the managed VPS inventory.
const additionalDeclaredExits = getInfrastructureConfig().catalog.additionalDeclaredExits;

const identifier = /^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,95}$/;
const normalized = (value: string): string => value.trim().toLowerCase().replace(/_/g, "-");

/** Exact inventory aliases only; a substring/tag/label is not an exit identity. */
function inventoryEntry(value: string | null): VpsRegistryEntry | undefined {
  if (!value) return undefined;
  const needle = normalized(value);
  return VPS_REGISTRY.find(entry =>
    [entry.id, entry.domain, entry.publicIp, entry.sshHost, ...entry.aliases]
      .some(alias => normalized(alias) === needle));
}

/**
 * The caller resolves the authenticated bundle first. This allowlisted DTO
 * never scans secure.nodes or exports registry objects/credentials wholesale.
 * Explicitly private and disabled rows remain excluded.
 */
export function buildRouteCatalog(bundle: Pick<ClientBundle, "endpoints">): ClientRouteCatalog {
  const identities = new Set<string>();
  const routes = bundle.endpoints
    .filter(endpoint => endpoint.enabled && endpoint.config.public_catalog !== false)
    .map((endpoint): ClientRoute => {
      if (!identifier.test(endpoint.id) || !identifier.test(endpoint.kind)) throw new Error("invalid route catalog identity");
      if (identities.has(endpoint.id)) throw new Error("duplicate route catalog identity");
      identities.add(endpoint.id);
      if (!endpoint.address || endpoint.address.length > 253 || Buffer.byteLength(endpoint.label, "utf8") > 512
          || /[\s/@?#]/.test(endpoint.address)
          || !Number.isInteger(endpoint.port) || endpoint.port < 1 || endpoint.port > 65535) {
        throw new Error("invalid route catalog entry");
      }
      const rawExit = typeof endpoint.config.exit_vps_id === "string" ? endpoint.config.exit_vps_id.trim() : null;
      const exitId = rawExit && identifier.test(rawExit) ? rawExit : null;
      const exit = inventoryEntry(exitId);
      const declared = exit ?? additionalDeclaredExits.find(item => item.id === exitId);
      const entry = inventoryEntry(endpoint.address);
      const expectedIp = declared?.publicIp;
      const configuredRelay = typeof endpoint.config.relay_entry === "boolean" ? endpoint.config.relay_entry : null;
      const matchesRegistryTransport = exit?.clientAddress === endpoint.address && exit.clientPort === endpoint.port;
      return {
        id: endpoint.id,
        label: endpoint.label,
        transport: endpoint.kind,
        entry: { address: endpoint.address, port: endpoint.port, vpsId: entry?.id ?? null },
        declared: {
          exitVpsId: declared?.id ?? exitId,
          exitCountry: declared?.countryCode ?? null,
          expectedExitIpv4: expectedIp && isIP(expectedIp) === 4 ? [expectedIp] : [],
          expectedExitIpv6: expectedIp && isIP(expectedIp) === 6 ? [expectedIp] : [],
          relay: configuredRelay ?? (matchesRegistryTransport ? exit.clientVia !== null : null),
          protocolScope: "tcp-primary",
        },
      };
    })
    .sort((a, b) => a.id < b.id ? -1 : a.id > b.id ? 1 : 0);
  if (routes.length > 1024) throw new Error("route catalog exceeds the route limit");
  const schema = 1 as const;
  const revision = createHash("sha256").update(JSON.stringify({ schema, routes })).digest("hex");
  return { schema, revision, routes };
}
