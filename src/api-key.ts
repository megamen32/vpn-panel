import crypto from "node:crypto";

/**
 * Compare a bearer token from the request headers with the expected secret.
 *
 * The comparison is constant time, and a missing or empty expectation always
 * fails: a listener that was never given a secret must not authorize anyone.
 */
export function checkBearerKey(
  headers: Record<string, string | string[] | undefined>,
  expected: string,
): boolean {
  if (!expected) return false;
  const rawAuth = headers["authorization"];
  const auth = Array.isArray(rawAuth) ? rawAuth[0] : rawAuth;
  if (!auth) return false;
  const match = /^Bearer\s+(.+)$/i.exec(auth);
  if (!match) return false;
  const given = Buffer.from(match[1], "utf8");
  const wanted = Buffer.from(expected, "utf8");
  if (given.length !== wanted.length) return false;
  return crypto.timingSafeEqual(given, wanted);
}
