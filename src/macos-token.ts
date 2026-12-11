import { randomBytes, timingSafeEqual } from "node:crypto";

/**
 * Capability token for the bootstrap rootless macOS client.
 *
 * It lives in the environment, not in source: it is a real credential, and a
 * literal here would travel into every clone, mirror and build context.
 *
 * When it is unset the token falls back to a random value generated at
 * startup. That keeps the panel serving everyone else while making the macOS
 * client fail closed with 401 instead of matching an empty bearer.
 */
const fromEnv = process.env.MACOS_CONFIG_TOKEN;

if (!fromEnv) {
  console.warn(
    "MACOS_CONFIG_TOKEN is not set; the macOS config API will reject every request",
  );
}

export const MACOS_CONFIG_TOKEN = fromEnv || randomBytes(32).toString("hex");

/**
 * Compare a bearer header with the capability token.
 *
 * The comparison is constant time: a plain string comparison leaks the
 * length and the prefix of the token through the response time.
 */
export function checkMacosToken(headers: Record<string, string | string[] | undefined>): boolean {
  const rawAuth = headers["authorization"];
  const auth = Array.isArray(rawAuth) ? rawAuth[0] : rawAuth;
  if (!auth) return false;
  const match = /^Bearer\s+(.+)$/i.exec(auth);
  if (!match) return false;
  const given = Buffer.from(match[1], "utf8");
  const expected = Buffer.from(MACOS_CONFIG_TOKEN, "utf8");
  if (given.length !== expected.length) return false;
  return timingSafeEqual(given, expected);
}
