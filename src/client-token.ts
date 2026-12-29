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
