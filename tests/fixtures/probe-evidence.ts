// Independent contract fixture; no operational entry point.
import { randomUUID } from "node:crypto";
import { mkdir, open, rename, unlink } from "node:fs/promises";
import path from "node:path";
import {
  classifyCurlProbe,
  type RestrictedProbeLaneKind,
  type RestrictedProbeStability,
  type RestrictedServiceProbeEvidence,
  type RestrictedServiceStatusProbeResult,
  type RestrictedServicesCatalog,
  type RestrictedServicesStatus,
} from "../../src/restricted-services.js";

const CURL_CONNECT_TIMEOUT_SECONDS = 5;
const CURL_MAX_TIME_SECONDS = 8;
export type ProbeLaneKind = RestrictedProbeLaneKind;
export type ProbeStability = RestrictedProbeStability;
export interface ProbeLane {
  id: string;
  label: string;
  kind: ProbeLaneKind;
  resolveIp: string | null;
  proxyUrl: string | null;
  dnsServer?: string;
}

export type ProbeAttemptEvidence = RestrictedServiceProbeEvidence;
export type ProbeLaneResult = RestrictedServiceStatusProbeResult;
export type ProbeLaneSummary = RestrictedServicesStatus["summary"][string];
export type ProbeStatusDocument = RestrictedServicesStatus;
function sanitizeDiagnostic(value: string): string {
  return value
    .replace(/([a-z][a-z0-9+.-]*:\/\/)[^\s/@]+(?::[^\s/@]*)?@/gi, "$1[redacted]@")
    .replace(/\b(token|password|passwd|secret|api[_-]?key)=([^\s&]+)/gi, "$1=[redacted]")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, 500);
}

export function curlAttemptEvidence(
  attempt: number,
  startedAt: string,
  durationMs: number,
  exitCode: number | null,
  stdout: string,
  stderr: string,
): ProbeAttemptEvidence {
  const result = classifyCurlProbe(exitCode, stdout, sanitizeDiagnostic(stderr));
  return {
    attempt,
    startedAt,
    durationMs,
    curlExitCode: exitCode,
    reachable: result.reachable,
    httpCode: result.httpCode,
    latencyMs: result.latencyMs,
    remoteIp: result.remoteIp,
    error: result.error,
  };
}

export function curlArguments(url: string, lane: ProbeLane): string[] {
  const target = new URL(url);
  const targetPort = target.port || "443";
  const args = [
    "--proto",
    "=https",
    "--http1.1",
    "--silent",
    "--show-error",
    "--output",
    "/dev/null",
    "--write-out",
    "%{http_code}\t%{time_total}\t%{remote_ip}",
    "--connect-timeout",
    String(CURL_CONNECT_TIMEOUT_SECONDS),
    "--max-time",
    String(CURL_MAX_TIME_SECONDS),
    "--user-agent",
    "vpn-panel-restricted-services/2.0",
  ];

  if (lane.kind === "http-proxy") {
    if (!lane.proxyUrl) throw new Error(`proxy URL is missing for lane ${lane.id}`);
    // An empty no-proxy list prevents ambient NO_PROXY from silently bypassing the explicit lane.
    args.push("--noproxy", "", "--proxy", lane.proxyUrl);
  } else {
    // Direct and SNI probes must not inherit ambient HTTP(S)_PROXY settings from systemd.
    args.push("--noproxy", "*");
    if (lane.kind === "sni") {
      if (!lane.resolveIp) throw new Error(`resolve IP is missing for lane ${lane.id}`);
      args.push("--resolve", `${target.hostname}:${targetPort}:${lane.resolveIp}`);
    }
  }
  args.push(url);
  return args;
}

export function aggregateProbeAttempts(attempts: ProbeAttemptEvidence[]): ProbeLaneResult {
  if (!attempts.length) return skippedProbe("no attempts configured");
  const successful = attempts.filter((attempt) => attempt.reachable);
  const representative = [...successful].sort((left, right) => (left.latencyMs ?? Number.MAX_SAFE_INTEGER) - (right.latencyMs ?? Number.MAX_SAFE_INTEGER))[0]
    ?? attempts.at(-1)!;
  const failures = attempts.length - successful.length;
  // A single timeout is insufficient evidence for down, even when this helper is used outside the CLI's minimum-two-attempt contract.
  const stability: ProbeStability = failures === 0 ? "stable" : successful.length > 0 || attempts.length === 1 ? "flaky" : "down";
  const lastFailure = [...attempts].reverse().find((attempt) => !attempt.reachable);
  return {
    reachable: successful.length > 0,
    stability,
    attempts: attempts.length,
    successes: successful.length,
    httpCode: representative.httpCode,
    latencyMs: representative.latencyMs,
    remoteIp: representative.remoteIp,
    error: failures === 0 ? null : `${failures}/${attempts.length} attempts failed${lastFailure?.error ? `: ${lastFailure.error}` : ""}`,
    evidence: attempts,
  };
}

export function skippedProbe(error: string): ProbeLaneResult {
  return {
    reachable: false,
    stability: "skipped",
    attempts: 0,
    successes: 0,
    httpCode: null,
    latencyMs: null,
    remoteIp: null,
    error,
    evidence: [],
  };
}

interface ConsumerProbeDependencies {
  resolve4: (host:string, server:string) => Promise<string[]>;
  curl: (url:string, lane:ProbeLane, attempt:number) => Promise<ProbeAttemptEvidence>;
}
/** Resolve through the real router first; never turn DNS failure into a forced-edge success. */
export async function probeConsumerPath(url:string, server:string, attempt:number,
  dependencies:ConsumerProbeDependencies,
): Promise<ProbeAttemptEvidence> {
  const started = Date.now(), startedAt = new Date(started).toISOString();
  let addresses:string[];
  try {
    addresses = await dependencies.resolve4(new URL(url).hostname, server);
    if (!addresses.length) throw Object.assign(new Error("DNS returned no A addresses"),{code:"ENODATA"});
  } catch (error) {
    const code = String((error as NodeJS.ErrnoException).code || "DNS_ERROR");
    return {attempt,startedAt,durationMs:Date.now()-started,curlExitCode:null,reachable:false,httpCode:null,
      latencyMs:null,remoteIp:null,error:"Router DNS failed: " + code,dnsServer:server,dnsCode:code,dnsAnswers:[]};
  }
  const dnsDurationMs = Date.now()-started;
  const result = await dependencies.curl(url,{id:"lan_consumer",label:"LAN DNS + HTTPS",kind:"sni",resolveIp:addresses[0],proxyUrl:null},attempt);
  const successful = result.reachable && result.httpCode !== null && result.httpCode >= 200 && result.httpCode < 400;
  return {...result,startedAt,durationMs:Date.now()-started,latencyMs:Date.now()-started,
    reachable:successful,error:successful ? null : result.error || "Unexpected HTTP " + result.httpCode,
    dnsServer:server,dnsCode:"NOERROR",dnsAnswers:addresses,dnsDurationMs};
}

export function buildProbeLanes(catalog: RestrictedServicesCatalog): ProbeLane[] {
  const lanes: ProbeLane[] = [
    {id:"lan_consumer",label:"LAN router DNS + HTTPS",kind:"consumer",resolveIp:null,proxyUrl:null,dnsServer:catalog.lanDnsServer || "10.77.0.10"},
    { id: "direct_ru", label: "RU direct", kind: "direct", resolveIp: null, proxyUrl: null },
    { id: "lan_sni", label: "LAN SNI gateway", kind: "sni", resolveIp: catalog.lanEdgeIp, proxyUrl: null },
    ...catalog.publicEdges.map((edge) => ({ id: edge.id, label: edge.label, kind: "sni" as const, resolveIp: edge.ip, proxyUrl: null })),
    ...catalog.lanProxies.map((proxy) => ({ id: proxy.id, label: proxy.label, kind: "http-proxy" as const, resolveIp: null, proxyUrl: proxy.url })),
  ];
  const laneIds = new Set<string>();
  for (const lane of lanes) {
    if (laneIds.has(lane.id)) throw new Error(`duplicate probe lane id: ${lane.id}`);
    laneIds.add(lane.id);
  }
  return lanes;
}

export function buildLaneSummary(results: ProbeLaneResult[]): ProbeLaneSummary {
  return {
    reachable: results.filter((result) => result.reachable).length,
    stable: results.filter((result) => result.stability === "stable").length,
    flaky: results.filter((result) => result.stability === "flaky").length,
    down: results.filter((result) => result.stability === "down").length,
    skipped: results.filter((result) => result.stability === "skipped").length,
    total: results.length,
    attempts: results.reduce((total, result) => total + result.attempts, 0),
    successes: results.reduce((total, result) => total + result.successes, 0),
  };
}

export async function writeStatusAtomically(status: ProbeStatusDocument, file: string): Promise<void> {
  const directory = path.dirname(file);
  await mkdir(directory, { recursive: true, mode: 0o750 });
  const temporary = path.join(directory, `.${path.basename(file)}.tmp-${process.pid}-${randomUUID()}`);
  let renamed = false;
  try {
    const handle = await open(temporary, "wx", 0o640);
    try {
      await handle.writeFile(`${JSON.stringify(status, null, 2)}\n`, "utf8");
      await handle.sync();
    } finally {
      await handle.close();
    }
    await rename(temporary, file);
    renamed = true;
    const directoryHandle = await open(directory, "r");
    try {
      await directoryHandle.sync();
    } finally {
      await directoryHandle.close();
    }
  } catch (error: unknown) {
    if (!renamed) {
      try {
        await unlink(temporary);
      } catch (cleanupError: unknown) {
        if ((cleanupError as NodeJS.ErrnoException).code !== "ENOENT") throw cleanupError;
      }
    }
    throw error;
  }
}
