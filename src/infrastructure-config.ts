import { existsSync, readFileSync, statSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { z } from "zod";

const port = z.number().int().min(1).max(65535);
const names = z.array(z.string().trim().min(1));
const capabilities = z.object({
  publicDnsEdge: z.boolean(),
  lanEgress: z.boolean(),
  lanBalancerTag: z.string().optional(),
  dedicatedPublicDnsProfile: z.literal("vusa").optional(),
});
const vpsSchema = z.object({
  id: z.string().trim().min(1),
  label: z.string(),
  domain: z.string(),
  publicIp: z.string(),
  countryCode: z.string(),
  endpoint: z.string(),
  cdn2Host: z.string().default(""),
  xrayConfigPath: z.string(),
  realityPort: port,
  realityBind: z.string(),
  nginxStream: z.boolean(),
  sshHost: z.string(),
  transportPort: port,
  healthUrl: z.string(),
  sni: z.string(),
  clientId: z.string().default(""),
  clientAddress: z.string(),
  clientPort: port,
  clientSni: z.string(),
  clientVia: z.string().nullable(),
  originAddress: z.string(),
  originPort: port,
  aliases: names,
});
const edgePresetSchema = z.object({
  id: z.string().trim().min(1),
  label: z.string().optional(),
  publicIp: z.string(),
  streamConfigPath: z.string(),
  obsoleteStreamConfigPaths: names.optional(),
  streamAccessLog: z.boolean().optional(),
  ownSni: names,
  ownBackend: z.string(),
  edgeBackend: z.string(),
  capabilities: capabilities.optional(),
  specialRoutes: z.array(z.object({ sni: z.string(), backend: z.string(), label: z.string().optional() })),
});

export const infrastructureConfigSchema = z.object({
  version: z.literal(1),
  app: z.object({
    publicBaseUrl: z.string().url(),
    certificateZone: z.string().default(""),
    fixedClientLogin: z.string().default("bootstrap"),
    happProviderCode: z.string().default(""),
    bootstrapFallbackIp: z.string().default(""),
    bootstrapFallbackHosts: names.optional(),
  }),
  catalog: z.object({
    additionalDeclaredExits: z.array(z.object({
      id: z.string().trim().min(1), countryCode: z.string(), publicIp: z.string(),
    })).default([]),
    retiredEndpointIds: names,
    endpointOrder: names,
    mobileRelayEndpointOrder: names,
    diagnosticEndpointOrder: names,
    legacyFallbackEndpointOrder: names,
    subscriptionEndpointOrder: names,
    macosDirectEndpointOrder: names,
    macosRelayFallbackOrder: names,
  }),
  vpsRegistry: z.array(vpsSchema),
  macosIpByHost: z.record(z.string(), z.string()),
  smartEdgePresets: z.record(z.string(), edgePresetSchema),
  regionalRelays: z.object({
    address: z.string(),
    cdnZone: z.string(),
    names: z.record(z.string(), z.string()),
    finlandExtraName: z.string(),
  }).optional(),
  announceNameOverrides: z.record(z.string(), z.string()).default({}),
  networkMap: z.object({
    routerHost: z.string(),
    routerAddress: z.string(),
    serverAddress: z.string(),
    resolverAddress: z.string(),
    backupResolverAddress: z.string(),
    publicDnsHost: z.string(),
    publicDnsAddress: z.string().default(""),
    panelDisplayUrl: z.string(),
    bypassAddress: z.string(),
    standbyEdgeAddress: z.string().default(""),
    testHostAddress: z.string().default(""),
    serverLabel: z.string(),
    paths: z.array(z.object({ title: z.string(), steps: names })),
    services: z.array(z.object({ unit: z.string(), note: z.string() })),
    dnsChecks: z.array(z.object({ name: z.string(), meaning: z.string() })),
  }),
  routing: z.object({
    tailscaleGateway: z.string().optional(),
    controlDirectCidrs: names.optional(),
    additionalPrivilegeDirectCidrs: names.optional(),
    privateDnsSuffixes: names.optional(),
    homeNetwork: z.object({
      probeAddress: z.string().trim().min(1),
      cidr: z.string().trim().min(1),
      gateway: z.string().trim().min(1),
    }).optional(),
    subscriptionDirectDomains: names.default([]),
    directDomains: names.default([]),
    directSuffixes: names.default([]),
    protectedControlDomains: names.default([]),
  }).default({ subscriptionDirectDomains: [], directDomains: [], directSuffixes: [], protectedControlDomains: [] }),
}).passthrough().superRefine((config, context) => {
  const ids = new Set<string>();
  for (const [index, entry] of config.vpsRegistry.entries()) {
    if (ids.has(entry.id)) context.addIssue({ code: "custom", path: ["vpsRegistry", index, "id"], message: "Duplicate identity" });
    ids.add(entry.id);
  }
  for (const [index, entry] of config.vpsRegistry.entries()) {
    if (entry.clientVia !== null && !ids.has(entry.clientVia)) {
      context.addIssue({ code: "custom", path: ["vpsRegistry", index, "clientVia"], message: "Unknown relay identity" });
    }
  }
});

export type InfrastructureConfig = z.infer<typeof infrastructureConfigSchema>;
export type InfrastructureVpsEntry = z.infer<typeof vpsSchema>;

const projectRoot = fileURLToPath(new URL("../", import.meta.url));
const examplePath = path.join(projectRoot, "config", "infrastructure.example.json");
const privatePath = path.join(projectRoot, "private", "infrastructure.json");

/** A protected local file wins over the non-routable public demonstration config. */
export function infrastructureConfigPath(): string {
  if (process.env.VPN_PANEL_INFRA_CONFIG !== undefined) {
    const configured = process.env.VPN_PANEL_INFRA_CONFIG.trim();
    if (!configured) throw new Error("VPN_PANEL_INFRA_CONFIG must name an infrastructure configuration file");
    return path.resolve(configured);
  }
  return existsSync(privatePath) ? privatePath : examplePath;
}

/** Never include a rejected value, JSON input, or validator details in an error. */
export function loadInfrastructureConfig(configPath = infrastructureConfigPath()): InfrastructureConfig {
  const resolved = path.resolve(configPath);
  let raw: string;
  try {
    const info = statSync(resolved);
    if (!info.isFile()) throw new Error("not a file");
    if (resolved !== examplePath && process.platform !== "win32" && (info.mode & 0o077) !== 0) {
      throw new Error("owner-only");
    }
    raw = readFileSync(resolved, "utf8");
  } catch (error: unknown) {
    if (error instanceof Error && error.message === "owner-only") {
      throw new Error("Infrastructure configuration must have owner-only permissions: " + resolved);
    }
    throw new Error("Cannot read infrastructure configuration: " + resolved);
  }
  try {
    return infrastructureConfigSchema.parse(JSON.parse(raw));
  } catch {
    throw new Error("Invalid infrastructure configuration: " + resolved);
  }
}

let cached: { path: string; value: InfrastructureConfig } | undefined;
/** Configuration is fixed for a process; restart it after changing protected files. */
export function getInfrastructureConfig(): InfrastructureConfig {
  const selected = infrastructureConfigPath();
  if (!cached || cached.path !== selected) cached = { path: selected, value: loadInfrastructureConfig(selected) };
  return cached.value;
}
