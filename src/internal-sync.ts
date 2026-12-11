import fastify, { type FastifyInstance, type FastifyRequest } from "fastify";
import { checkBearerKey } from "./api-key.js";

/**
 * The single path the SmartDNS gateways pull from the panel: the enabled
 * client list plus the canonical routing policy.
 */
export const INTERNAL_SYNC_PATH = "/api/internal/smart-dns/clients";

export interface InternalSyncOptions {
  /** Bearer the gateway has to present; an empty value closes the listener. */
  healthApiKey: string;
  /** Builds the sync payload; shared with the public route. */
  buildPayload: () => Promise<unknown>;
  /** Path the listener answers on. */
  path?: string;
}

/**
 * Build the LAN-only listener that feeds the SmartDNS gateways.
 *
 * The panel's public listener stays on loopback, so the gateways on the LAN
 * had no reachable control plane and kept a stale routing policy until the
 * next deploy. This listener answers one path only, still requires the health
 * API key, and never exposes the rest of the panel.
 */
export function createInternalSyncApp(options: InternalSyncOptions): FastifyInstance {
  const syncPath = options.path || INTERNAL_SYNC_PATH;
  const app = fastify({ logger: false });
  app.get(syncPath, async (request: FastifyRequest, reply) => {
    if (!checkBearerKey(request.headers, options.healthApiKey)) {
      return reply.code(401).send({ error: "unauthorized" });
    }
    return options.buildPayload();
  });
  return app;
}
