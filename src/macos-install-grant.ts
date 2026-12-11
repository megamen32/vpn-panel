import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import type { DbPool } from "./db.js";
import { bundleForClientToken } from "./client-token.js";

export const MACOS_INSTALL_GRANT_PREFIX = "bezmac1.";
export const WINDOWS_INSTALL_GRANT_PREFIX = "bezwin1.";
type Platform = "macos" | "windows";
export const MACOS_INSTALL_GRANT_TTL_SECONDS = 72 * 60 * 60;

const PURPOSE = {macos: "vpn-panel/macOS/install/GET:/install/bez/v1\0", windows: "vpn-panel/windows/install/GET:/install/bez-windows/v1\0"};
const ACCOUNT_ID = /^[1-9][0-9]{0,18}$/;
const FORMAT = /^(?:bezmac1|bezwin1)\.([1-9][0-9]{0,18})\.([1-9][0-9]{0,9})\.([A-Za-z0-9_-]{22})\.([0-9a-f]{64})$/;
const MAX_ACCOUNT_ID = 9223372036854775807n;

function validAccountId(accountId: string): boolean {
  return ACCOUNT_ID.test(accountId) && accountId.trim() === accountId && BigInt(accountId) <= MAX_ACCOUNT_ID;
}

function signature(subscriptionToken: string, payload: string, platform: Platform): Buffer {
  return createHmac("sha256", subscriptionToken).update(PURPOSE[platform]).update(payload).digest();
}

/** A redeemable bootstrap credential. Its expiry limits downloads, not a client's existing subscription. */
function issueInstallGrant(platform: Platform,
  accountId: string,
  subscriptionToken: string,
  options: { now?: number; ttlSeconds?: number } = {},
): string {
  const now = options.now ?? Math.floor(Date.now() / 1000);
  const ttl = options.ttlSeconds ?? MACOS_INSTALL_GRANT_TTL_SECONDS;
  if (!validAccountId(accountId) || !subscriptionToken || !Number.isSafeInteger(now) || now < 0 ||
      !Number.isSafeInteger(ttl) || ttl < 1 || ttl > MACOS_INSTALL_GRANT_TTL_SECONDS || now + ttl > 9999999999) {
    throw new Error("Invalid macOS install grant parameters");
  }
  const nonce = randomBytes(16).toString("base64url");
  const payload = [accountId, now + ttl, nonce].join(".");
  return (platform === "macos" ? MACOS_INSTALL_GRANT_PREFIX : WINDOWS_INSTALL_GRANT_PREFIX) + payload + "." + signature(subscriptionToken, payload, platform).toString("hex");
}

async function redeemInstallGrant(platform: Platform,
  pool: DbPool,
  grant: string,
  now = Math.floor(Date.now() / 1000),
): Promise<string | null> {
  if (!grant.startsWith(platform === "macos" ? MACOS_INSTALL_GRANT_PREFIX : WINDOWS_INSTALL_GRANT_PREFIX) || grant.length > 128 || !Number.isSafeInteger(now) || now < 0) return null;
  const match = FORMAT.exec(grant);
  if (!match || match[0] !== grant) return null;
  const [, accountId, expiry, nonce, mac] = match;
  const expiresAt = Number(expiry);
  if (!validAccountId(accountId) || expiresAt <= now || expiresAt - now > MACOS_INSTALL_GRANT_TTL_SECONDS) return null;

  // Unverified but well-formed requests need only an indexed key lookup.
  // Load the existing full client bundle and record normal usage only after verifying the signature.
  const owner = await pool.query<{ token: string }>(
    `select st.token
     from accounts a
     join vpn_clients vc on vc.account_id = a.id
     join subscription_tokens st on st.client_id = vc.id
     where a.id = $1 and a.role = 'user' and a.enabled and vc.enabled and st.enabled
     order by st.created_at desc limit 1`,
    [accountId],
  );
  const token = owner.rows[0]?.token;
  if (!token) return null;
  if (!timingSafeEqual(signature(token, [accountId, expiry, nonce].join("."), platform), Buffer.from(mac, "hex"))) return null;
  const bundle = await bundleForClientToken(pool, token);
  return bundle?.accountId === accountId && bundle.token === token ? token : null;
}

/** Existing macOS credentials remain byte-for-byte compatible. */
export function issueMacosInstallGrant(accountId: string, token: string, options: {now?: number; ttlSeconds?: number} = {}) {
  return issueInstallGrant("macos", accountId, token, options);
}
export function issueWindowsInstallGrant(accountId: string, token: string, options: {now?: number; ttlSeconds?: number} = {}) {
  return issueInstallGrant("windows", accountId, token, options);
}
export function redeemMacosInstallGrant(pool: DbPool, grant: string, now?: number) {
  return redeemInstallGrant("macos", pool, grant, now);
}
export function redeemWindowsInstallGrant(pool: DbPool, grant: string, now?: number) {
  return redeemInstallGrant("windows", pool, grant, now);
}
