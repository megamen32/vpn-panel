import { getInfrastructureConfig } from "./infrastructure-config.js";
import { readFile, stat } from "node:fs/promises";
import { z } from "zod";

// Deployment policy can retain stored routes while excluding them from publication.
const retiredVusaEndpointIds = new Set(getInfrastructureConfig().catalog.retiredEndpointIds);

const nodeSchema = z.object({
  id: z.string(),
  label: z.string().optional(),
  enabled: z.boolean().default(true),
  /** Public product endpoint: synchronised into every enabled user subscription. */
  public_catalog: z.boolean().default(false),
  /** Explicit owner pin: retain a public route without changing its health. */
  subscription_pinned: z.boolean().optional(),
  /** Physical exit identity, distinct from a shared public entry address. */
  exit_vps_id: z.string().trim().min(1).optional(),
  /** This endpoint enters through a relay and may participate in AUTO. */
  relay_entry: z.boolean().optional(),
  kind: z.string().default("vless-reality"),
  address: z.string(),
  port: z.coerce.number().int().positive(),
  public_key: z.string().optional(),
  short_id: z.string().optional(),
  profiles: z.array(z.string()).optional(),
  flow: z.string().optional(),
  sni: z.string().optional(),
  fingerprint: z.string().optional(),
  fragment: z.string().optional(),
  noises: z.string().optional(),
  query: z.record(z.string(), z.string()).optional(),
});

const secureConfigSchema = z.object({
  defaults: z
    .object({
      fingerprint: z.string().default("firefox"),
      flow: z.string().default("xtls-rprx-vision"),
      sni: z.string().default("ya.ru"),
      domain_strategy: z.string().default("IPIfNonMatch"),
      fragment: z.string().optional(),
      noises: z.string().optional(),
    })
    .default({
      fingerprint: "firefox",
      flow: "xtls-rprx-vision",
      sni: "ya.ru",
      domain_strategy: "IPIfNonMatch",
    }),
  nodes: z.array(nodeSchema),
  server_configs: z.record(z.string(), z.record(z.string(), z.unknown())).default({}),
  happ: z
    .object({
      provider_code: z.string().default(getInfrastructureConfig().app.happProviderCode),
      auth_key: z.string().default(""),
      base_url: z.string().default("https://happ-proxy.com"),
    })
    .default({
      provider_code: getInfrastructureConfig().app.happProviderCode,
      auth_key: "",
      base_url: "https://happ-proxy.com",
    }),
  vps: z
    .object({
      host: z.string().default(""),
      port: z.coerce.number().int().default(22),
      username: z.string().default("root"),
      password: z.string().default(""),
      private_key: z.string().default(""),
      passphrase: z.string().default(""),
      label: z.string().default("VPS"),
    })
    .default({
      host: "",
      port: 22,
      username: "root",
      password: "",
      private_key: "",
      passphrase: "",
      label: "VPS",
    }),
  vps_list: z
    .array(
      z.object({
        id: z.string(),
        host: z.string(),
        port: z.coerce.number().int().default(22),
        username: z.string().default("root"),
        password: z.string().default(""),
        private_key: z.string().default(""),
        passphrase: z.string().default(""),
        label: z.string(),
      }),
    )
    .default([]),
});

export type SecureNode = z.infer<typeof nodeSchema>;
export type SecureConfig = z.infer<typeof secureConfigSchema>;

export async function loadSecureConfig(path: string): Promise<SecureConfig> {
  // The file holds the Reality keys, the VPS credentials and the happ key.
  // A copy that the group or the world can read is a leak, so the panel
  // refuses to start instead of running with an exposed secret.
  const info = await stat(path);
  if ((info.mode & 0o077) !== 0) {
    throw new Error(
      `${path} must not be readable by group or others (current mode ${(info.mode & 0o777).toString(8)})`,
    );
  }
  const raw = await readFile(path, "utf8");
  return parseSecureConfigText(raw);
}

export function parseSecureConfigText(raw: string): SecureConfig {
  const config = secureConfigSchema.parse(JSON.parse(raw));
  for (const node of config.nodes) {
    if (retiredVusaEndpointIds.has(node.id)) node.enabled = false;
  }
  return config;
}

export function endpointProfile(node: SecureNode): string {
  return node.profiles?.[0] || node.id;
}

/** Stable relay products and owner-managed regional exits shown to users. */
export const endpointOrder = getInfrastructureConfig().catalog.endpointOrder;

/** Safari-profile variants that keep the stable primary ingress for mobile networks. */
export const mobileRelayEndpointOrder = getInfrastructureConfig().catalog.mobileRelayEndpointOrder;

/**
 * Low-level routes retained for health checks and admin diagnostics.
 *
 * VUSA keeps several independent public-443 transports plus a high-port H2
 * fallback so restrictive mobile networks never depend on :28443.
 */
export const diagnosticEndpointOrder = getInfrastructureConfig().catalog.diagnosticEndpointOrder;

/** Previously advertised direct transports restored as client fallbacks. */
export const legacyFallbackEndpointOrder = getInfrastructureConfig().catalog.legacyFallbackEndpointOrder;

/** Regional products and distinct CDN paths remain available across client networks. */
export const subscriptionEndpointOrder = getInfrastructureConfig().catalog.subscriptionEndpointOrder;

const userFacingEndpointIds: ReadonlySet<string> = new Set(endpointOrder);

/** Return whether an endpoint is part of the built-in public product catalog. */
export function isUserFacingEndpoint(id: string): boolean {
  return userFacingEndpointIds.has(id);
}

const subscriptionEndpointIds: ReadonlySet<string> = new Set(subscriptionEndpointOrder);

/** Return whether an endpoint is emitted in normal client subscriptions. */
export function isSubscriptionEndpoint(id: string): boolean {
  return subscriptionEndpointIds.has(id);
}
