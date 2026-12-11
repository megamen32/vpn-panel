/**
 * Mask the credentials that travel inside a request URL.
 *
 * A subscription token is the credential of a client, and the panel logs the
 * URL of every request. Without the mask every token of every client ends up
 * in the systemd journal in plain text, where any local process and every
 * journal backup can read it.
 */
const REDACTED = "<redacted>";

/** Replace the subscription token in a path and the token in a query string. */
export function redactSecretsInUrl(url: string): string {
  return url
    .replace(/(\/sub\/)[^/?#]+/g, `$1${REDACTED}`)
    .replace(/([?&]token=)[^&#]*/g, `$1${REDACTED}`);
}
