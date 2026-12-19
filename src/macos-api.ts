import { buildRouteCatalog } from "./bez-route-catalog.js";
import { registerNativeRuntimeRoutes } from "./bez-native-runtime.js";
import { loadBezPublication, legacyBezPublication } from "./bez-recommended-policy.js";
import { BEZ_CONTROL_DIRECT_CIDRS } from "./routing-rules.js";
import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import { readFile, stat } from "node:fs/promises";
import { join } from "node:path";
import { z } from "zod";
import type { DbPool } from "./db.js";
import { BEZ_CLI_VERSION, bezMacInstallerScript, macHostsScript } from "./macos-installer.js";
import { loadSmartDnsPolicy, type SmartDnsPolicy } from "./smart-dns-policy.js";
import { projectDesktopSmartDnsPolicy, type ReviewedDesktopSmartDnsPolicy } from "./desktop-smart-dns-publication.js";
import { RU_GEO_ASSETS, type RuGeoAsset } from "./ru-geo.js";
import { macosEndpointDisplayNames, macosXraySubscription } from "./subscriptions.js";
import type { SecureConfig } from "./secure-config.js";
import { bearerToken, bundleForClientToken, clientTokenFromRequest, clientTokenValid } from "./client-token.js";
import { MACOS_INSTALL_GRANT_PREFIX, redeemMacosInstallGrant } from "./macos-install-grant.js";

export type MacosRouteDependencies = {
  baseUrl: string;
  pool: DbPool;
  secure: SecureConfig;
  loadPolicy?: () => Promise<SmartDnsPolicy>;
  /** Trusted backend only; no provider means no desktop publication. */
  loadReviewedDesktopSmartDnsPolicy?: (accountId: string) => Promise<ReviewedDesktopSmartDnsPolicy | null>;
  geoDir?: string;
};

/** RU-only geo assets the client needs for the "everything except Russia" profile. */
const GEO_ASSET_NAMES = new Set([
  "geoip.dat",
  "geosite.dat",
  "ru-domains.json",
  "singbox-ru-domains.json",
  "singbox-ru-ips.json",
]);
const DEFAULT_GEO_DIR = "/etc/vpn-panel/xray-geo-ru";
const endpointName = z.string().regex(/^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,95}$/);
const bezEndpointReport = z.object({
  installation: z.string().uuid(),
  checkedAt: z.string().datetime(),
  strategy: z.enum(["leastping", "maxspeed"]),
  samples: z.array(z.object({
    group: endpointName,
    endpoint: endpointName,
    latencyMs: z.number().int().nonnegative().max(30_000).nullable(),
    speedMbps: z.number().positive().max(100_000).nullable(),
    reachable: z.boolean(),
  }).strict()).min(1).max(128),
}).strict();

/** Register the public bootstrap and fixed-profile macOS Xray API. */
export function registerMacosRoutes(app: FastifyInstance, dependencies: MacosRouteDependencies): void {
  const loadPolicy = dependencies.loadPolicy || (() => loadSmartDnsPolicy());

  // The bootstrap carries a credential: the client it installs fetches its
  // configuration with the token inside the script. An anonymous visitor
  // must not receive one, so the installer answers only to a request that
  // presents a token, and hands out the configuration of that token only.
  app.get("/install/bez", async (request, reply) => {
    const supplied = clientTokenFromRequest(request);
    let token: string | null = null;
    if (supplied?.startsWith(MACOS_INSTALL_GRANT_PREFIX)) {
      const query = request.query as { token?: unknown } | undefined;
      if (request.method === "GET" && query?.token === undefined && supplied === bearerToken(request.headers)) {
        token = await redeemMacosInstallGrant(dependencies.pool, supplied);
      }
    } else if (supplied && await clientTokenValid(dependencies.pool, supplied)) {
      token = supplied;
    }
    if (!token) {
      return reply
        .code(401)
        .header("cache-control", "no-store")
        .type("text/plain; charset=utf-8")
        .send("The installer needs your personal token. Take the install command from your account page.");
    }
    return reply
      .type("text/plain; charset=utf-8")
      .header("cache-control", "no-store")
      .send(bezMacInstallerScript(dependencies.baseUrl, token));
  });

  app.get("/install/bez/version", async (request, reply) => {
    const token = clientTokenFromRequest(request);
    if (!token || !(await clientTokenValid(dependencies.pool, token))) {
      return reply
        .code(401)
        .header("cache-control", "no-store")
        .type("application/json; charset=utf-8")
        .send({ error: "unauthorized" });
    }
    return reply
      .type("application/json; charset=utf-8")
      .header("cache-control", "no-store")
      .send({ version: BEZ_CLI_VERSION });
  });

  app.get("/install/mac-hosts.sh", async (_request, reply) => reply
    .type("text/plain; charset=utf-8")
    .header("cache-control", "no-store")
    .send(macHostsScript()));

  /** A request carries a valid client token: the capability one or a subscription one. */
  const isClientToken = async (request: FastifyRequest): Promise<boolean> => {
    const token = bearerToken(request.headers as Record<string, string | string[] | undefined>);
    if (!token) return false;
    return clientTokenValid(dependencies.pool, token);
  };

  registerNativeRuntimeRoutes(app, { authorize: isClientToken });

  const clientConfig = async (request: FastifyRequest, reply: FastifyReply) => {
    const rawMode = (request.query as { mode?: unknown }).mode;
    if (rawMode !== "smart" && rawMode !== "all" && rawMode !== "ru") {
      return reply.code(400).header("cache-control", "no-store").send({ error: "mode must be smart, all or ru" });
    }
    const unauthorized = () => reply
      .code(401)
      .header("www-authenticate", 'Bearer realm="BezVPN bootstrap"')
      .header("cache-control", "no-store")
      .send({ error: "unauthorized" });
    // The capability token of the panel serves the fixed rootless profile, a
    // subscription token serves the account that owns it.
    const token = bearerToken(request.headers as Record<string, string | string[] | undefined>);
    if (!token) return unauthorized();
    const bundle = await bundleForClientToken(dependencies.pool, token);
    if (!bundle) return unauthorized();
    const routeCatalog = buildRouteCatalog(bundle);
    return reply
      .header("x-bez-route-catalog-revision", routeCatalog.revision)
      .type("application/json; charset=utf-8")
      .header("cache-control", "no-store")
      .send(macosXraySubscription(bundle, dependencies.secure, await loadPolicy(), rawMode, await loadBezPublication()));
  };
  // Public mirror of the RU-only geo pair. The databases are derived from
  // public upstream data, so any client can pull them without credentials —
  // phones on a censored network often cannot reach GitHub at all.
  app.get("/geo/:name", async (request: FastifyRequest, reply: FastifyReply) => {
    const name = (request.params as { name?: string }).name ?? "";
    if (!RU_GEO_ASSETS.includes(name as RuGeoAsset)) {
      return reply.code(404).header("cache-control", "no-store").send({ error: "unknown geo asset" });
    }
    const path = join(geoDir, name);
    try {
      const info = await stat(path);
      if (!info.isFile() || info.size === 0) throw new Error("empty");
      const body = await readFile(path);
      return reply
        .type("application/octet-stream")
        .header("cache-control", "public, max-age=3600")
        .header("content-length", String(body.length))
        .send(body);
    } catch {
      return reply.code(503).header("cache-control", "no-store").send({ error: "geo asset is not available" });
    }
  });

  app.get("/api/user/client-xray-config", clientConfig);
  // Kept for already-installed clients; new desktop clients use the neutral URL.
  app.get("/api/user/macos-xray-config", clientConfig);

  app.post("/api/user/bez-endpoint-health", { bodyLimit: 16_384 }, async (request, reply) => {
    const token = bearerToken(request.headers);
    const bundle = token && await bundleForClientToken(dependencies.pool, token);
    if (!bundle) return reply.code(401).send({ error: "unauthorized" });
    const parsed = bezEndpointReport.safeParse(request.body);
    if (!parsed.success) return reply.code(400).send({ error: "invalid Bez endpoint report" });
    const { installation, checkedAt, strategy, samples } = parsed.data;
    const age = Date.now() - Date.parse(checkedAt);
    if (age < -60_000 || age > 3_600_000) return reply.code(400).send({ error: "invalid report time" });
    // Keep local link measurements out of the shared subscription health score.
    await dependencies.pool.query(`
      insert into bez_endpoint_reports (account_id, installation, checked_at, strategy, samples)
      values ($1, $2, $3, $4, $5)
      on conflict (account_id, installation) do update set
        checked_at = excluded.checked_at, strategy = excluded.strategy, samples = excluded.samples
      where excluded.checked_at > bez_endpoint_reports.checked_at
    `, [bundle.accountId, installation, checkedAt, strategy, JSON.stringify(samples)]);
    return reply.code(202).send({ ok: true });
  });

  // The "everything except Russia" profile needs the RU-only geo pair. The
  // client downloads it once and refreshes it daily; the panel rebuilds the
  // files from upstream every night.
  const geoDir = dependencies.geoDir || process.env.VPN_PANEL_XRAY_GEO_RU_DIR || DEFAULT_GEO_DIR;
  app.get("/api/user/client-geo/:name", async (request: FastifyRequest, reply: FastifyReply) => {
    const name = (request.params as { name?: string }).name ?? "";
    if (!GEO_ASSET_NAMES.has(name)) {
      return reply.code(404).header("cache-control", "no-store").send({ error: "unknown geo asset" });
    }
    if (!(await isClientToken(request))) {
      return reply
        .code(401)
        .header("www-authenticate", 'Bearer realm="BezVPN"')
        .header("cache-control", "no-store")
        .send({ error: "unauthorized" });
    }
    const path = join(geoDir, name);
    try {
      const info = await stat(path);
      if (!info.isFile() || info.size === 0) throw new Error("empty");
      const body = await readFile(path);
      return reply
        .type("application/octet-stream")
        .header("cache-control", "no-store")
        .header("content-length", String(body.length))
        .send(body);
    } catch {
      return reply.code(503).header("cache-control", "no-store").send({ error: "geo asset is not available" });
    }
  });

  const clientPolicy = (desktopOptInAllowed: boolean) => async (request: FastifyRequest, reply: FastifyReply) => {
    const token = bearerToken(request.headers);
    const bundle = token && await bundleForClientToken(dependencies.pool, token);
    if (!bundle) {
      return reply
        .code(401)
        .header("www-authenticate", 'Bearer realm="BezVPN bootstrap"')
        .header("cache-control", "no-store")
        .send({ error: "unauthorized" });
    }
    const publication = await loadBezPublication().catch(() => null);
    const {schema, desktopSmartDns: wantsDesktopSmartDns} = request.query as {schema?:unknown;desktopSmartDns?:unknown};
    if (schema !== undefined && schema !== "1" && schema !== "2") {
      return reply.code(400).header("cache-control","no-store").send({error:"unsupported policy schema"});
    }
    if (schema !== "2" && publication?.groups.some(group => group.enabled && group.egressGuard)) {
      return reply.code(409).header("cache-control", "no-store").send({
        error: "This policy requires a schema 2 client", code: "unsupported_policy_capability",
      });
    }
    const routeCatalog = buildRouteCatalog(bundle);
    reply
      .type("application/json; charset=utf-8")
      .header("cache-control", "no-store")
      .header("x-bez-route-catalog-revision", routeCatalog.revision);
    const policy = await loadPolicy();
    const provider = dependencies.loadReviewedDesktopSmartDnsPolicy;
    const project = async () => {
      if (!desktopOptInAllowed || schema !== "2" || wantsDesktopSmartDns !== "1" || !bundle.accountId || !provider) return null;
      try {
        return projectDesktopSmartDnsPolicy(bundle.accountId, policy, await provider(bundle.accountId));
      } catch {
        // A missing/unavailable publication must not change existing policy or auth.
        return null;
      }
    };
    const desktopSmartDns = await project();
    return reply
      .send({ ...policy, ...(desktopSmartDns ? {desktopSmartDns} : {}), protectedDirectCidrs: [...BEZ_CONTROL_DIRECT_CIDRS], routeCatalog,
        ...(schema === "2" ? { endpointLabels: macosEndpointDisplayNames(bundle, dependencies.secure) } : {}),
        bezRecommendations: publication && (schema === "2" ? publication : legacyBezPublication(publication)) });
  };
  app.get("/api/user/client-policy", clientPolicy(true));
  // Kept for already-installed macOS dashboards.
  app.get("/api/user/macos-policy", clientPolicy(false));
}
