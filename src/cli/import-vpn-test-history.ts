import crypto from "node:crypto";
import { spawnSync } from "node:child_process";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { readdir, readFile } from "node:fs/promises";
import { loadAppConfig } from "../config.js";
import { createPool } from "../db.js";
import { recordVpnTestEvent, type VpnTestEvent } from "../vpn-test-telemetry.js";

type LegacyEndpoint = {
  endpoint?: string;
  id?: string;
  pass?: number;
  fail?: number;
  eligible?: boolean;
  error?: string;
  sites?: Array<Record<string, unknown>>;
};

type LegacyRun = {
  timestamp?: string;
  startedAt?: string;
  host?: string;
  node?: string;
  engine?: string;
  profile?: string;
  results?: LegacyEndpoint[];
  endpoints?: LegacyEndpoint[];
  summary?: Record<string, unknown>;
};

function wireMethod(node: string): "4g" | "wire-internal" | "wire-external" {
  if (node.includes("android") || node.includes("4g") || node.includes("mobile")) return "4g";
  if (node.includes("mac") || node.includes("external")) return "wire-external";
  return "wire-internal";
}

function hostRole(node: string): "server-44" | "server-88" | "server-100" | "mac" | "android" {
  if (node.includes("android")) return "android";
  if (node.includes("mac")) return "mac";
  if (node.includes("44")) return "server-44";
  if (node.includes("88")) return "server-88";
  return "server-100";
}

type HistoryMetadata = Pick<VpnTestEvent, "target" | "profile">;

function historyMetadata(parsed: LegacyRun, planner: string | undefined): HistoryMetadata {
  const targetId = parsed.node ?? parsed.host ?? "legacy-unknown";
  if (planner) {
    if (!path.isAbsolute(planner)) throw new Error("selected Rust history metadata planner must be absolute");
    const result = spawnSync(planner, ["legacy-history-metadata", "--json"], {
      input: JSON.stringify({ targetId, engine: parsed.engine, profile: parsed.profile }),
      encoding: "utf8", maxBuffer: 128 * 1024, timeout: 5000,
      env: process.platform === "win32" && process.env.SystemRoot ? { SystemRoot: process.env.SystemRoot } : {},
    });
    const error = "selected Rust history metadata planner failed";
    if (result.error || result.status !== 0) throw new Error(error);
    const output = JSON.parse(result.stdout);
    const target = output?.target;
    if (!target || target.id !== targetId || target.accessMethod !== "socks-proxy" ||
        !["external-mobile", "external-wired", "lan"].includes(target.networkClass) ||
        !["4g", "wire-external", "wire-internal"].includes(target.wireMethod) ||
        !["android", "mac", "server-44", "server-88", "server-100"].includes(target.hostRole) ||
        !["xray", "smartdns", "sing-box"].includes(target.client) ||
        !["quick", "health", "benchmark"].includes(output.profile)) throw new Error(error);
    return { target: { id: target.id, accessMethod: target.accessMethod, networkClass: target.networkClass,
      wireMethod: target.wireMethod, hostRole: target.hostRole, client: target.client }, profile: output.profile };
  }
  const selectedWireMethod = wireMethod(targetId);
  const target: VpnTestEvent["target"] = {
    id: targetId,
    networkClass: selectedWireMethod === "4g" ? "external-mobile" : selectedWireMethod === "wire-external" ? "external-wired" : "lan",
    client: parsed.engine?.includes("sing-box") ? "sing-box" : parsed.engine?.includes("smartdns") ? "smartdns" : "xray",
    accessMethod: "socks-proxy" as const,
    wireMethod: selectedWireMethod,
    hostRole: hostRole(targetId),
  };
  const profile = parsed.profile === "quick" || parsed.profile === "health" ? parsed.profile : "benchmark";
  return { target, profile };
}

function event(input: Omit<VpnTestEvent, "schemaVersion" | "eventId">): VpnTestEvent {
  return { schemaVersion: 1, eventId: crypto.randomUUID(), ...input };
}

async function filesUnder(root: string): Promise<string[]> {
  try {
    return (await readdir(root, { withFileTypes: true }))
      .filter((entry) => entry.isFile() && entry.name.endsWith(".json"))
      .map((entry) => path.join(root, entry.name));
  } catch {
    return [];
  }
}

export async function importFile(file: string, record: (event: VpnTestEvent) => Promise<unknown>): Promise<boolean> {
  const content = await readFile(file, "utf8");
  const parsed = JSON.parse(content) as LegacyRun;
  const endpoints = parsed.endpoints ?? parsed.results ?? [];
  if (endpoints.length === 0) return false;
  const runId = `legacy-${crypto.createHash("sha256").update(content).digest("hex").slice(0, 32)}`;
  const timestamp = parsed.startedAt ?? parsed.timestamp ?? new Date().toISOString();
  const { target, profile } = historyMetadata(parsed, process.env.VPN_PANEL_HISTORY_PLANNER);
  let sequence = 1;
  await record(event({ runId, sequence: sequence++, timestamp, type: "run_started", profile, target, payload: { engine: parsed.engine ?? "legacy", artifactPath: file } }));
  let eligible = 0;
  let errors = 0;
  for (const endpoint of endpoints) {
    const endpointId = endpoint.endpoint ?? endpoint.id ?? "unknown";
    for (const site of endpoint.sites ?? []) {
      await record(event({
        runId,
        sequence: sequence++,
        timestamp,
        type: "stage_finished",
        profile,
        target,
        endpoint: endpointId,
        stage: String(site.label ?? site.url ?? "site"),
        payload: site,
      }));
    }
    const isEligible = endpoint.eligible ?? (!endpoint.error && Number(endpoint.fail ?? 0) === 0);
    if (isEligible) eligible++;
    if (endpoint.error) errors++;
    await record(event({ runId, sequence: sequence++, timestamp, type: "endpoint_finished", profile, target, endpoint: endpointId, payload: { ...endpoint, eligible: isEligible } }));
  }
  const summary = parsed.summary ?? { total: endpoints.length, eligible, failed: endpoints.length - eligible - errors, errors };
  await record(event({ runId, sequence, timestamp, type: "run_finished", profile, target, payload: { summary, artifactPath: file } }));
  return true;
}

async function main(): Promise<void> {
  const config = loadAppConfig();
  const pool = createPool(config);
  const roots = [path.resolve("bench-results"), path.resolve("vpn-testing/results")];
  const files = (await Promise.all(roots.map(filesUnder))).flat();
  let imported = 0;
  for (const file of files) {
    try {
      if (await importFile(file, (item) => recordVpnTestEvent(pool, item))) imported++;
    } catch (error) {
      console.error(`skip ${file}: ${String(error)}`);
    }
  }
  await pool.end();
  console.log(JSON.stringify({ scanned: files.length, imported }));
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) await main();
