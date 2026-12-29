// Independent contract fixture; no operational entry point.
import { type DbPool } from "../../src/db.js";
import { HAOS_AUTO_CLIENT_LOGIN } from "../../src/haos-regional-autoheal.js";
import { server44SingBoxConfig, type Server44ServiceClient } from "../../src/lan-singbox-config.js";
import { type SecureConfig } from "../../src/secure-config.js";
import type { Endpoint } from "../../src/types.js";

/** One pinned connection observes endpoints and the existing service assignment atomically. */
export async function loadServer44Config(client: Pick<DbPool, "query">, secure: SecureConfig, nowMs: number) {
  await client.query("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY");
  try {
    const endpoints = await client.query<Endpoint>(
      "select id, label, kind, address, port, profile_id, enabled, sort_order, config" +
      " from endpoints order by sort_order, id",
    );
    const service = await client.query<Omit<Server44ServiceClient, "expires_at_ms"> & { expires_at: Date | null }>(
      "select a.login, a.role, a.enabled account_enabled, a.expires_at," +
      " vc.xray_uuid::text uuid, vc.enabled client_enabled," +
      " array(select cp.endpoint_id from client_profiles cp join endpoints e on e.id=cp.endpoint_id" +
      " where cp.client_id=vc.id and e.enabled=true order by cp.endpoint_id) endpoints" +
      " from accounts a left join vpn_clients vc on vc.account_id=a.id where a.login=$1",
      [HAOS_AUTO_CLIENT_LOGIN],
    );
    return server44SingBoxConfig(endpoints.rows, secure, service.rows.map(({ expires_at, ...row }) => ({
      ...row, expires_at_ms: expires_at === null ? null : new Date(expires_at).getTime(),
    })), nowMs);
  } finally {
    await client.query("ROLLBACK");
  }
}
