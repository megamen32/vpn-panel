/** One optional PAC adapter for both desktop clients.
 * Routing, direct/private networks, blocking and fallback live in Xray.
 * Only loopback and unqualified local names bypass the local HTTP listener.
 */
export const BEZ_PAC_TEMPLATE = String.raw`function FindProxyForURL(url, host) {
  host = host.toLowerCase().replace(/\.$/, "");
  if (host.charAt(0) === "[" && host.charAt(host.length - 1) === "]") host = host.slice(1, -1);
  if (host === "localhost" || /\.localhost$/.test(host) || host === "::1" ||
      /^127\.[0-9]+\.[0-9]+\.[0-9]+$/.test(host) ||
      (host.indexOf(".") === -1 && host.indexOf(":") === -1)) return "DIRECT";
  return "PROXY 127.0.0.1:__BEZ_HTTP_PORT__";
}
`;

export function renderBezPac(port: number): string {
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error("Invalid Bez HTTP proxy port");
  return BEZ_PAC_TEMPLATE.replace("__BEZ_HTTP_PORT__", String(port));
}

/** Diagnostics report ownership, not a potentially sensitive PAC URL. */
export const BEZ_PAC_URL = "http://127.0.0.1:28110/proxy.pac";
