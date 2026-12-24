import pg from "pg";
import type { AppConfig } from "./config.js";

const { Pool } = pg;

export type DbPool = pg.Pool;

/**
 * An idle pooled client emits "error" when PostgreSQL or PgBouncer drops it
 * (restart, administrator termination, failed server login). Without a
 * listener Node treats that as an unhandled error and exits the whole panel,
 * which then crash-loops until the database is back. pg already discards the
 * broken client, so the next query opens a fresh connection; only log here.
 */
export function logPoolClientError(error: Error & { code?: string }): void {
  console.error(JSON.stringify({
    level: 50,
    time: Date.now(),
    msg: "PostgreSQL pool client error; the client was discarded and the pool will reconnect",
    code: error.code ?? null,
    error: error.message,
  }));
}

export function createPool(config: Pick<AppConfig, "databaseUrl">): DbPool {
  const pool = new Pool({
    connectionString: config.databaseUrl,
    // Named in pg_stat_activity and in endpoint_scope_events.
    application_name: "vpn-panel-ts",
    max: 10,
  });
  pool.on("error", logPoolClientError);
  return pool;
}
