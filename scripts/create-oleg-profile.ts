/**
 * One-shot helper: creates the VPN client profile for Oleg.
 *
 * It goes through the same repository helpers as POST /api/admin/users, so
 * account, vpn_client, subscription token and client_profiles are created
 * exactly the way the admin UI creates them. The smart-DNS client row is
 * added afterwards to match the other active accounts.
 *
 * The generated password is written to a 0600 file and never printed.
 */
import crypto from "node:crypto";
import { chmod, writeFile } from "node:fs/promises";
import { loadAppConfig } from "../src/config.js";
import { createPool } from "../src/db.js";
import { createUser, ensureSmartDnsClient } from "../src/repository.js";

const LOGIN = "Oleg";
const DISPLAY_NAME = "Олег";
const CREDENTIALS_PATH = "/home/vpnuser/.local/oleg-vpn-credentials";
const PUBLIC_BASE_URL = process.env.VPN_PANEL_PUBLIC_BASE_URL || "https://vpn.example.com";

// Same endpoint set as the reference account (Nikita), so the new client has
// the identical set of capabilities.
const ENDPOINT_IDS = [
  "de-cdn",
  "de-cdn2",
  "de-direct",
  "de-direct-ws",
  "de-grpc",
  "de-httpupgrade",
  "de-hysteria2",
  "de-xhttp",
  "de-xhttp-h2",
  "fi-helsinki-relay",
  "fi-hysteria2",
  "full-de-relay",
  "full-de-relay-mobile",
  "full-us-relay",
  "full-us-relay-mobile",
  "smart-de-relay",
  "smart-de-relay-mobile",
  "smart-us-relay",
  "smart-us-relay-mobile",
  "us-cdn",
  "us-cdn2",
  "us-direct-ws",
  "us-grpc",
  "us-httpupgrade",
  "us-hysteria2",
  "us-reality",
  "us-xhttp",
  "us-xhttp-h2",
  "us-xhttp-h2-443",
];

async function main(): Promise<void> {
  const config = loadAppConfig();
  const pool = createPool(config);
  try {
    const existing = await pool.query(
      `select a.id::text as account_id, a.login, a.display_name, vc.id::text as client_id
         from accounts a
         join vpn_clients vc on vc.account_id = a.id
        where lower(a.login) = lower($1)`,
      [LOGIN],
    );
    if (existing.rows.length > 0) {
      console.log(`account ${existing.rows[0].login} already exists, nothing to create`);
      return;
    }

    const password = `${crypto.randomBytes(24).toString("base64url")}aA1!`;
    const xrayUuid = crypto.randomUUID();
    const accountId = await createUser(pool, {
      login: LOGIN,
      displayName: DISPLAY_NAME,
      password,
      xrayUuid,
      endpointIds: ENDPOINT_IDS,
    });
    await ensureSmartDnsClient(pool, accountId);

    const created = await pool.query(
      `select a.id::text as account_id, vc.id::text as client_id, vc.xray_uuid::text as xray_uuid,
              (select st.token from subscription_tokens st
                where st.client_id = vc.id and st.enabled = true
                order by st.created_at desc limit 1) as token,
              (select count(*)::int from client_profiles cp where cp.client_id = vc.id) as endpoints
         from accounts a
         join vpn_clients vc on vc.account_id = a.id
        where a.id = $1`,
      [accountId],
    );
    const row = created.rows[0];

    await writeFile(
      CREDENTIALS_PATH,
      [
        "# VPN panel credentials for Oleg",
        `# created: ${new Date().toISOString()}`,
        `login=${LOGIN}`,
        `display_name=${DISPLAY_NAME}`,
        `password=${password}`,
        `account_id=${row.account_id}`,
        `client_id=${row.client_id}`,
        `xray_uuid=${row.xray_uuid}`,
        `subscription_token=${row.token}`,
        `subscription_url=${PUBLIC_BASE_URL}/sub/${row.token}/plain`,
        "",
      ].join("\n"),
      { mode: 0o600 },
    );
    await chmod(CREDENTIALS_PATH, 0o600);

    console.log(`created account ${LOGIN} (account_id=${row.account_id}, client_id=${row.client_id})`);
    console.log(`endpoints granted: ${row.endpoints}`);
    console.log(`credentials stored in ${CREDENTIALS_PATH} (0600)`);
  } finally {
    await pool.end();
  }
}

await main();
