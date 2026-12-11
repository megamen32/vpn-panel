import { createHash, randomUUID } from "node:crypto";
import { open, readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import pg from "pg";
import type { DbPool } from "../db.js";
import { createUser } from "../repository.js";
import { loadSecureConfig, type SecureConfig } from "../secure-config.js";
import { randomPassword } from "../tokens.js";
import { regionalRelayServerConfig } from "../xray-configs.js";
import {
  HAOS_AUTO_CLIENT_LOGIN, HAOS_REGIONAL_AUTO, HAOS_REGIONAL_AUTO_TAGS,
  regionalAutoLeavesFromNative, withRegionalAutoLeaves, type JsonObject,
} from "../haos-regional-autoheal.js";

type ServiceClient = {
  account_id: string; role: string; account_enabled: boolean; expires_at: Date | null;
  client_id: string | null; uuid: string | null; client_enabled: boolean | null; endpoints: string[];
};

async function serviceClient(pool: DbPool): Promise<ServiceClient | null> {
  const result = await pool.query<ServiceClient>(
    "select a.id::text account_id, a.role, a.enabled account_enabled, a.expires_at," +
    " vc.id::text client_id, vc.xray_uuid::text uuid, vc.enabled client_enabled," +
    " array(select cp.endpoint_id from client_profiles cp join endpoints e on e.id=cp.endpoint_id" +
    " where cp.client_id=vc.id and e.enabled=true order by cp.endpoint_id) endpoints" +
    " from accounts a left join vpn_clients vc on vc.account_id=a.id where a.login=$1",
    [HAOS_AUTO_CLIENT_LOGIN],
  );
  if (result.rows.length > 1) throw new Error("HAOS regional AUTO: ambiguous service account");
  return result.rows[0] || null;
}

export async function loadRegionalAutohealLeaves(
  secure: SecureConfig,
  options: { ensureClient?: boolean; required?: boolean } = {},
): Promise<{ leaves: JsonObject[]; created: boolean }> {
  if (!process.env.DATABASE_URL) throw new Error("HAOS regional AUTO: DATABASE_URL is required");
  const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL, max: 1 });
  let created = false;
  try {
    let client = await serviceClient(pool);
    if (!client && options.ensureClient) {
      const wanted = HAOS_REGIONAL_AUTO.map((item) => item.endpoint);
      const endpoints = await pool.query("select id from endpoints where enabled=true and id=any($1::text[])", [wanted]);
      if (endpoints.rows.length !== 3) throw new Error("HAOS regional AUTO: required public endpoints are missing");
      try {
        await createUser(pool, {
          login: HAOS_AUTO_CLIENT_LOGIN, displayName: "HAOS Smart Edge router",
          password: randomPassword(), xrayUuid: randomUUID(), endpointIds: wanted,
        });
        created = true;
      } catch (error) {
        if (!(error && typeof error === "object" && "code" in error && error.code === "23505")) throw error;
        if (!await serviceClient(pool)) throw error;
      }
    }
    await pool.query("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY");
    client = await serviceClient(pool);
    if (!client) {
      if (options.required !== false) throw new Error("HAOS regional AUTO: service client is missing; explicit --ensure-client is required");
      return { leaves: [], created };
    }
    if (client.role !== "user" || !client.account_enabled || !client.client_enabled || !client.uuid ||
        (client.expires_at && new Date(client.expires_at).getTime() <= Date.now())) {
      throw new Error("HAOS regional AUTO: existing service client is disabled, expired or invalid");
    }
    if (!HAOS_REGIONAL_AUTO.every((spec) => client!.endpoints.includes(spec.endpoint))) {
      throw new Error("HAOS regional AUTO: service client assignments are incomplete");
    }
    if (secure.server_configs["regional-relays"]?.geo_auto_enabled !== true) {
      throw new Error("HAOS regional AUTO: regional geo AUTO is not enabled");
    }
    const serverNames: Record<string, string> = {};
    for (const spec of HAOS_REGIONAL_AUTO) {
      const node = secure.nodes.find((item) => item.id === spec.endpoint && item.enabled);
      const serverName = node?.sni || node?.query?.sni;
      if (!serverName) throw new Error("HAOS regional AUTO: canonical SNI is missing for " + spec.endpoint);
      serverNames[spec.region] = serverName;
    }
    const native = await regionalRelayServerConfig(pool, secure);
    const leaves = regionalAutoLeavesFromNative(native, client.uuid, serverNames, secure.defaults.fingerprint);
    return { leaves, created };
  } finally {
    await pool.query("ROLLBACK").catch(() => {});
    await pool.end();
  }
}

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  let inputPath = "", outputPath = "", ensureClient = false;
  for (let index = 0; index < args.length; index++) {
    const arg = args[index];
    if (arg === "--ensure-client") ensureClient = true;
    else if (arg === "--input" || arg === "--output") {
      const value = args[++index];
      if (!value) throw new Error("HAOS regional AUTO: missing path argument");
      if (arg === "--input") inputPath = value; else outputPath = value;
    } else if (arg.startsWith("--input=")) inputPath = arg.slice(8);
    else if (arg.startsWith("--output=")) outputPath = arg.slice(9);
    else throw new Error("HAOS regional AUTO: unknown command argument");
  }
  if (!path.isAbsolute(inputPath) || !path.isAbsolute(outputPath) || inputPath === outputPath) {
    throw new Error("HAOS regional AUTO: separate absolute --input and --output paths are required");
  }
  const input = JSON.parse(await readFile(inputPath, "utf8")) as JsonObject;
  const secure = await loadSecureConfig(process.env.VPN_PANEL_SECURE_CONFIG || "/etc/vpn-panel/secure.json");
  const { leaves, created } = await loadRegionalAutohealLeaves(secure, { ensureClient, required: true });
  const candidate = withRegionalAutoLeaves(input, leaves);
  const body = JSON.stringify(candidate, null, 2) + "\n";
  const output = await open(outputPath, "wx", 0o600);
  try { await output.writeFile(body); await output.sync(); } finally { await output.close(); }
  console.log(JSON.stringify({
    created_client: created, relay_count: leaves.length, tags: HAOS_REGIONAL_AUTO_TAGS,
    sha256: createHash("sha256").update(body).digest("hex"),
  }));
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch((error: unknown) => {
    const message = error instanceof Error && error.message.startsWith("HAOS regional AUTO:")
      ? error.message : "HAOS regional AUTO: operation failed";
    console.error(message);
    process.exitCode = 1;
  });
}
