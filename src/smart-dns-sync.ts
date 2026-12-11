import type { DbPool } from "./db.js";
import { listEnabledSmartDnsRuntimeClients } from "./repository.js";
import { loadSmartDnsPolicy } from "./smart-dns-policy.js";
import { smartDnsModeClients } from "./smart-dns-modes.js";

/**
 * The state the SmartDNS gateways pull from the panel: the enabled client
 * list plus the canonical routing policy.
 *
 * The public route and the LAN-only listener share this builder, so both
 * sides always see the same payload.
 */
export async function smartDnsSyncPayload(pool: DbPool) {
  const policy = await loadSmartDnsPolicy();
  const clients = await listEnabledSmartDnsRuntimeClients(pool);
  return {
    ok: true,
    generatedAt: new Date().toISOString(),
    clients: clients.flatMap(smartDnsModeClients),
    policy: { rules: policy.rules, revision: policy.revision },
  };
}
