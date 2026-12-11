import { getInfrastructureConfig } from "./infrastructure-config.js";
/**
 * Canonical VPS registry.
 *
 * Deployment identities and transport settings come from the protected
 * infrastructure configuration. The public source contains no operator hosts.
 */
export type VpsRegistryId = string;

export interface VpsRegistryEntry {
  readonly id: VpsRegistryId;
  readonly label: string;
  readonly domain: string;
  readonly publicIp: string;
  /** Declared physical exit country, not a measured client egress. */
  readonly countryCode: string;
  readonly endpoint: string;
  readonly xrayConfigPath: string;
  readonly realityPort: number;
  readonly realityBind: string;
  readonly nginxStream: boolean;
  readonly sshHost: string;
  readonly transportPort: number;
  readonly healthUrl: string;
  readonly sni: string;
  readonly clientId: string;
  readonly clientAddress: string;
  readonly clientPort: number;
  readonly clientSni: string;
  readonly clientVia: VpsRegistryId | null;
  readonly originAddress: string;
  readonly originPort: number;
  readonly aliases: readonly string[];
}

export const VPS_REGISTRY: readonly VpsRegistryEntry[] = getInfrastructureConfig().vpsRegistry;

const byId = new Map<VpsRegistryId, VpsRegistryEntry>(VPS_REGISTRY.map((entry) => [entry.id, entry]));

function normalize(value: string): string {
  return value.trim().toLowerCase().replace(/_/g, "-");
}

/** Resolve ids, hostnames, labels, aliases, or public addresses to one id. */
export function canonicalVpsId(value: string | null | undefined): VpsRegistryId | null {
  const needle = normalize(String(value || ""));
  if (!needle) return null;
  for (const entry of VPS_REGISTRY) {
    const candidates = [entry.id, entry.domain, entry.publicIp, entry.label, entry.sshHost, ...entry.aliases];
    if (candidates.some((candidate) => normalize(candidate) === needle || normalize(candidate).includes(needle) || needle.includes(normalize(candidate)))) {
      return entry.id;
    }
  }
  return null;
}

export function getVpsRegistryEntry(value: string | null | undefined): VpsRegistryEntry | undefined {
  const id = canonicalVpsId(value);
  return id ? byId.get(id) : undefined;
}

export function publicSniEdges(): Array<{ id: string; label: string; ip: string }> {
  return VPS_REGISTRY.map((entry) => ({ id: entry.id + "_sni", label: entry.label + " SNI", ip: entry.publicIp }));
}
