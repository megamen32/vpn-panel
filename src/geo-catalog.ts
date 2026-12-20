import { execFile } from "node:child_process";
import { readdir, stat } from "node:fs/promises";

import type { RoutingRule } from "./routing-rules.js";

export interface GeoAssetInfo {
  kind: "geoip" | "geosite";
  file: string;
  path: string;
  exists: boolean;
  bytes: number;
  size: string;
  tags: string[];
  usedTags: string[];
}

export interface GeoCatalog {
  directory: string;
  assets: GeoAssetInfo[];
  availableFiles: string[];
  generatedAt: string;
}

const formatBytes = (bytes: number): string => {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MiB`;
};

async function projectWithRust(planner: string, facts: object): Promise<GeoCatalog> {
  const request = JSON.stringify(facts);
  return new Promise((resolve, reject) => {
    const child = execFile(planner, ["geo-catalog-project", "--json"], {
      encoding: "utf8", timeout: 5000, maxBuffer: 2 * 1024 * 1024,
    }, (error, output) => {
      if (error) {
        reject(new Error("geo catalog planner failed", { cause: error }));
        return;
      }
      try { resolve(JSON.parse(output) as GeoCatalog); }
      catch (cause) { reject(new Error("geo catalog planner returned invalid JSON", { cause })); }
    });
    child.stdin?.on("error", (cause) => reject(new Error("geo catalog planner input failed", { cause })));
    child.stdin?.end(request);
  });
}

export async function inspectGeoCatalog(
  rules: readonly RoutingRule[],
  directory = process.env.VPN_PANEL_XRAY_GEO_DIR || "/etc/vpn-panel/xray-geo",
  { planner, now = () => new Date().toISOString() }: { planner?: string; now?: () => string } = {
    planner: process.env.VPN_PANEL_GEO_CATALOG_PLANNER,
  },
): Promise<GeoCatalog> {
  const bytes = async (file: string): Promise<number | null> => {
    try {
      const info = await stat(`${directory}/${file}`);
      return info.isFile() ? info.size : null;
    } catch { return null; }
  };
  const [availableFiles, geoipBytes, geositeBytes] = await Promise.all([
    readdir(directory).catch(() => [] as string[]), bytes("geoip.dat"), bytes("geosite.dat"),
  ]);
  const generatedAt = now();
  if (planner) {
    return projectWithRust(planner, {
      directory, availableFiles, geoipBytes, geositeBytes,
      rules: rules.map((rule) => rule.text), generatedAt,
    });
  }
  const used = { geoip: new Set<string>(), geosite: new Set<string>() };
  for (const rule of rules) {
    const match = /^(geoip|geosite):([a-z0-9_.-]+)$/i.exec(rule.text);
    if (match) used[match[1].toLowerCase() as "geoip" | "geosite"].add(match[2].toLowerCase());
  }
  // These selectors are compiled into the generated client profiles even when
  // the admin table has no explicit row for them.
  used.geoip.add("private");
  used.geoip.add("ru");
  used.geosite.add("ru-inside");
  // The "everything except Russia" client profile selects the RU category of
  // the RU-only geo pair the panel builds daily.
  used.geosite.add("category-ru");
  const measured = { geoip: geoipBytes, geosite: geositeBytes };
  const assets: GeoAssetInfo[] = (["geoip", "geosite"] as const).map((kind) => {
    const file = `${kind}.dat`;
    const count = measured[kind];
    const tags = [...used[kind]].sort();
    return {
      kind, file, path: `${directory}/${file}`, exists: count !== null, bytes: count ?? 0,
      size: count === null ? "not found" : formatBytes(count), tags, usedTags: [...tags],
    };
  });
  return { directory, assets, availableFiles: availableFiles.sort(), generatedAt };
}
