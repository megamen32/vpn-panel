import { readFileSync, statSync } from "node:fs";
import { join } from "node:path";

/**
 * Directory that holds the RU-only geo pair.
 *
 * The pair is rebuilt every night by scripts/build-ru-geo.py from the upstream
 * v2fly containers, so it stays around 370 KiB instead of the 25 MiB of the
 * full databases and covers the whole Russian domain list.
 */
export function ruGeoDir(): string {
  return process.env.VPN_PANEL_XRAY_GEO_RU_DIR || "/etc/vpn-panel/xray-geo-ru";
}

export type RuGeoAsset =
  | "geoip.dat"
  | "geosite.dat"
  | "ru-domains.json"
  | "singbox-ru-domains.json"
  | "singbox-ru-ips.json";

export const RU_GEO_ASSETS: RuGeoAsset[] = [
  "geoip.dat",
  "geosite.dat",
  "ru-domains.json",
  // sing-box rule sets in the source format. sing-box 1.12 removed the
  // legacy geosite/geoip rule fields and 1.13 dropped them outright, so a
  // sing-box client expresses the same Russian exception as a remote rule
  // set. The files are plain JSON on purpose: a binary .srs would need the
  // sing-box compiler on the build host, while the source format is read
  // straight from the panel's own public URL.
  "singbox-ru-domains.json",
  "singbox-ru-ips.json",
];

let domainCache = { mtimeMs: -1, rules: [] as string[] };

/**
 * Explicit Russian domain rules taken from the RU-only geosite.
 *
 * The plain Xray subscription embeds them instead of a `geosite:` selector so
 * it keeps working on clients whose own geo databases do not carry the Russian
 * category. A missing category would stop Xray from starting at all, while a
 * missing domain list only costs precision.
 */
export function ruDomainRules(): string[] {
  const path = join(ruGeoDir(), "ru-domains.json");
  try {
    const info = statSync(path);
    if (info.mtimeMs === domainCache.mtimeMs) return domainCache.rules;
    const parsed = JSON.parse(readFileSync(path, "utf8")) as { domains?: unknown };
    const rules = Array.isArray(parsed.domains)
      ? parsed.domains.filter((item): item is string => typeof item === "string")
      : [];
    domainCache = { mtimeMs: info.mtimeMs, rules };
    return rules;
  } catch {
    return [];
  }
}

/** Public URL a client can use to fetch one of the RU-only assets. */
export function ruGeoUrl(publicBaseUrl: string, asset: RuGeoAsset): string {
  return `${publicBaseUrl.replace(/\/+$/, "")}/geo/${asset}`;
}
