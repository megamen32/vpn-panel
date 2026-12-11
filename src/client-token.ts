import { getInfrastructureConfig } from "./infrastructure-config.js";
import { timingSafeEqual } from "node:crypto";
import { accountForLogin } from "./auth.js";
import type { DbPool } from "./db.js";
import { MACOS_CONFIG_TOKEN } from "./macos-token.js";
import { bundleByAccount, bundleByToken, type ClientBundle } from "./subscriptions.js";

/** The fixed profile of the rootless desktop client. */
const FIXED_CLIENT_LOGIN = getInfrastructureConfig().app.fixedClientLogin;

/** Read the bearer token of a request, if it carries one. */
export function bearerToken(headers: Record<string, string | string[] | undefined>): string | null {
  const raw = headers["authorization"];
  const auth = Array.isArray(raw) ? raw[0] : raw;
  if (!auth) return null;
  const match = /^Bearer\s+(.+)$/i.exec(auth);
  return match ? match[1] : null;
}

/** Compare two tokens in constant time. */
export function sameToken(given: string, expected: string): boolean {
  if (!given || !expected) return false;
  const a = Buffer.from(given, "utf8");
  const b = Buffer.from(expected, "utf8");
  if (a.length !== b.length) return false;
  return timingSafeEqual(a, b);
}

/**
 * The token of an installer request.
 *
 * A client that installs itself needs a credential, and the credential is
 * the one that identifies the client. An anonymous visitor gets none, so
 * the installer hands out no working configuration to the internet.
 */
export function clientTokenFromRequest(request: { query?: unknown; headers: Record<string, string | string[] | undefined> }): string | null {
  const query = (request.query ?? {}) as { token?: unknown };
  if (typeof query.token === "string" && query.token.trim()) return query.token.trim();
  return bearerToken(request.headers);
}

/**
 * Resolve the client a token belongs to.
 *
 * The capability token of the panel serves the fixed rootless profile, and a
 * subscription token serves the account that owns it. A bootstrap that
 * carries a subscription token therefore hands out the configuration of that
 * account and of nobody else.
 */
export async function bundleForClientToken(pool: DbPool, token: string): Promise<ClientBundle | null> {
  if (!token) return null;
  if (sameToken(token, MACOS_CONFIG_TOKEN)) {
    const account = await accountForLogin(pool, FIXED_CLIENT_LOGIN, "user");
    if (!account) return null;
    return bundleByAccount(pool, account.id);
  }
  return bundleByToken(pool, token);
}

/**
 * Check that a token is a credential of a real client.
 *
 * The capability token of the panel is a credential on its own: it names the
 * fixed rootless profile and needs no database lookup. A subscription token
 * must resolve to an enabled client, and only then it is a credential.
 */
export async function clientTokenValid(pool: DbPool, token: string): Promise<boolean> {
  if (!token) return false;
  if (sameToken(token, MACOS_CONFIG_TOKEN)) return true;
  return (await bundleByToken(pool, token)) !== null;
}

/** Authenticate a heartbeat without reading or ranking the whole endpoint catalog. */
export async function accountIdForClientToken(pool: DbPool, token: string): Promise<string | null> {
  if (!token) return null;
  if (sameToken(token, MACOS_CONFIG_TOKEN)) {
    return (await accountForLogin(pool, FIXED_CLIENT_LOGIN, "user"))?.id ?? null;
  }
  const result = await pool.query<{ account_id: string }>(
    `select a.id::text as account_id
     from subscription_tokens st
     join vpn_clients vc on vc.id = st.client_id
     join accounts a on a.id = vc.account_id
     where st.token = $1 and st.enabled and vc.enabled and a.enabled`,
    [token],
  );
  return result.rows[0]?.account_id ?? null;
}
