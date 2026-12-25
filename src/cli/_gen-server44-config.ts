import path from "node:path";
import { fileURLToPath } from "node:url";
import { loadAppConfig } from "../config.js";
import { createPool, type DbPool } from "../db.js";
import { HAOS_AUTO_CLIENT_LOGIN } from "../haos-regional-autoheal.js";
import { server44SingBoxConfig, type Server44ServiceClient } from "../lan-singbox-config.js";
import { nativeLanLaneSelector } from "../lan-proxy-native-adapter.js";
import { loadSecureConfig, type SecureConfig } from "../secure-config.js";
import type { Endpoint } from "../types.js";

/** One pinned connection observes endpoints and the existing service assignment atomically. */
export async function loadServer44Config(
  client: Pick<DbPool, "query">, secure: SecureConfig, nowMs: number,
  { plannerBinary }: { plannerBinary?: string } = { plannerBinary: process.env.BEZ_LAN_LANE_PLAN_BIN },
) {
  const selector = plannerBinary === undefined ? undefined : nativeLanLaneSelector(plannerBinary);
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
    })), nowMs, selector);
  } finally {
    await client.query("ROLLBACK");
  }
}

/** Print server-44's database-backed sing-box configuration as JSON. */
async function main(): Promise<void> {
  const app = loadAppConfig();
  const secure = await loadSecureConfig(app.secureConfigPath);
  const pool = createPool(app);
  try {
    const client = await pool.connect();
    try {
      const config = await loadServer44Config(client, secure, Date.now());
      process.stdout.write(`${JSON.stringify(config, null, 2)}\n`);
    } finally {
      client.release();
    }
  } finally {
    await pool.end();
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch((error: unknown) => {
    console.error(error instanceof Error && error.message.startsWith("server-44 ")
      ? error.message : "server-44 configuration generation failed");
    process.exitCode = 1;
  });
}
