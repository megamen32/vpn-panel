// router-desync.ts — live control and automatic scope refresh for the router's
// DPI desync (zapret/nfqws on the OpenWrt box, 10.77.0.10).
//
// The desync itself is owned by the router. Two things live here:
//
//   1. Status + control. The panel reads the router's live state over a
//      non-interactive SSH call (zapret running, nfqws pid, the nft
//      destination rule, the scope set, the list files and their age) and can
//      start/stop or reload the desync. Every action is written to a
//      server-side audit log with the state before and after the action.
//
//   2. The scope refresher. The desync must cover two things: the fleet edge
//      addresses (the Smart Edge relay hosts) and the real addresses of the
//      services the operator's DPI blocks by SNI. A LAN client that resolves a
//      blocked service itself (own DoH/DoT, bypassing the panel's SmartDNS)
//      talks straight to the internet, so the scope has to hold those
//      addresses too — the router's conntrack shows 905 outbound 443
//      connections, only ~215 of them (~24%) to the edge addresses.
//
// The router's zapret config belongs to another task, so nothing here is
// hardcoded: the filter mode, the IPSET_HOOK, the files the hook reads, the
// router-side resolver that fills them and the way the set picks the new
// content up are all derived from the router's LIVE state on every run.
// /opt/zapret/config and the hook script are never written by this module.

import { execFile, spawn } from "node:child_process";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import path from "node:path";
import { promisify } from "node:util";

import { adminLayout, escapeHtml, page } from "./html.js";
import { loadSmartEdgeConfig, type SmartEdgeTarget } from "./smart-edge-config.js";
import { loadRestrictedServicesCatalog } from "./restricted-services.js";
import { loadSmartDnsPolicy } from "./smart-dns-policy.js";
import { SmartDnsClient } from "./smart-dns-allowlist.js";
import { loadSecureConfig, type SecureConfig } from "./secure-config.js";

const execFileAsync = promisify(execFile);

/** Owner's persistent stop also blocks manual refresh and recovery paths. */
async function ownerDisabledDesync(): Promise<boolean> {
  try {
    await readFile("/etc/vpn-panel/router-desync-disabled");
    return true;
  } catch (error: unknown) {
    return (error as NodeJS.ErrnoException).code !== "ENOENT";
  }
}

// ---------------------------------------------------------------------------
// Router access
// ---------------------------------------------------------------------------

/** SSH alias of the router in the panel host's ~/.ssh/config. */
export function routerHost(): string {
  return process.env.VPN_PANEL_ROUTER_HOST || "router";
}

/**
 * Fixed, non-interactive SSH options. BatchMode forbids every interactive
 * prompt (a missing key must fail, never block the panel), ConnectTimeout
 * keeps an unreachable router from holding a request open.
 */
export const ROUTER_SSH_OPTIONS = ["-o", "BatchMode=yes", "-o", "ConnectTimeout=10"];

const READ_TIMEOUT_MS = 20_000;
const WRITE_TIMEOUT_MS = 120_000;
/** The router-side resolver resolves ~140 names over 3 resolvers and 4 rounds. */
const RESOLVER_TIMEOUT_MS = 900_000;
const RESTART_TIMEOUT_MS = 180_000;

export class RouterUnreachableError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "RouterUnreachableError";
  }
}

/** Run a read-only command on the router and return its stdout. */
async function routerRead(command: string, timeoutMs = READ_TIMEOUT_MS): Promise<string> {
  try {
    const { stdout } = await execFileAsync("ssh", [...ROUTER_SSH_OPTIONS, routerHost(), command], {
      timeout: timeoutMs,
      maxBuffer: 8 * 1024 * 1024,
      env: process.env,
    });
    return stdout;
  } catch (error: unknown) {
    const failure = error as NodeJS.ErrnoException & { stderr?: string; stdout?: string };
    const detail = (failure.stderr || failure.stdout || failure.message || String(error)).trim().split("\n")[0];
    throw new RouterUnreachableError(detail || "router SSH failed");
  }
}

/**
 * Run a command on the router with data on stdin. Used for the list upload
 * (content is piped into a temp file the router renames into place).
 */
function routerExec(command: string, input: string, timeoutMs = READ_TIMEOUT_MS): Promise<{ code: number; stdout: string; stderr: string }> {
  return new Promise((resolve, reject) => {
    const child = spawn("ssh", [...ROUTER_SSH_OPTIONS, routerHost(), command], { env: process.env });
    let stdout = "";
    let stderr = "";
    const timer = setTimeout(() => {
      child.kill("SIGKILL");
      reject(new RouterUnreachableError("router SSH timed out"));
    }, timeoutMs);
    child.stdout.on("data", (chunk: Buffer) => {
      stdout += chunk.toString();
    });
    child.stderr.on("data", (chunk: Buffer) => {
      stderr += chunk.toString();
    });
    child.on("error", (error) => {
      clearTimeout(timer);
      reject(new RouterUnreachableError(error.message));
    });
    child.on("close", (code) => {
      clearTimeout(timer);
      resolve({ code: code ?? 0, stdout, stderr });
    });
    child.stdin.on("error", () => {
      /* the remote side may close stdin early; the exit code carries the result */
    });
    child.stdin.end(input);
  });
}

// ---------------------------------------------------------------------------
// Router config parsing — the plan is derived, never hardcoded
// ---------------------------------------------------------------------------

export type RouterDesyncListKind = "ipset" | "hostlist" | "kernel-ipset" | "unknown";

/** How the running router fills the desync scope. */
export type RouterDesyncPlanMode = "hook" | "userspace-ipset" | "userspace-hostlist" | "unknown";

/** How the set picks up new content. */
export type RouterDesyncRebuild = "delete-table-restart" | "create-ipset" | "nfqws-reload" | "none";

export interface RouterDesyncConfig {
  /** Files handed to nfqws as `--ipset=` (address lists). */
  ipsetFiles: string[];
  /** Files handed to nfqws as `--hostlist=` (domain lists). */
  hostlistFiles: string[];
  /** `MODE_FILTER=` of the router config, when it sets one. */
  modeFilter: string | null;
  /** `IPSET_HOOK=` — the script that fills the kernel scope set. */
  ipsetHook: string | null;
}

export interface RouterDesyncPlan {
  mode: RouterDesyncPlanMode;
  /** The IPSET_HOOK script, when the router uses one. */
  hookFile: string | null;
  /** Files the hook reads, absolute paths. */
  hookFiles: string[];
  /** Of those, the files the panel writes (the fleet edge addresses). */
  panelFiles: string[];
  /** Of those, the files the router-side resolver writes. */
  resolverFiles: string[];
  /** The router-side resolver script, when one was found. */
  resolverScript: string | null;
  /** How the scope set picks the new content up. */
  rebuild: RouterDesyncRebuild;
  /** The nft set that holds the scope. */
  setName: string;
  /** The nft table that holds the set. */
  tableName: string;
  /** The primary list file. */
  listFile: string;
  listKind: RouterDesyncListKind;
}

function unquote(value: string): string {
  return value.replace(/^["']|["']$/g, "").trim();
}

function unique(values: string[]): string[] {
  return [...new Set(values.filter(Boolean))];
}

/**
 * Extract the list references from the router's zapret config. The config
 * format is a shell fragment, so the options are read out of the raw text
 * instead of being sourced.
 */
export function parseZapretConfig(text: string): RouterDesyncConfig {
  const collect = (flag: string): string[] => {
    const found: string[] = [];
    const pattern = new RegExp(`--${flag}=([^\\s"']+)`, "g");
    let match: RegExpExecArray | null;
    while ((match = pattern.exec(text)) !== null) {
      const value = unquote(match[1]);
      if (value) found.push(value);
    }
    return unique(found);
  };
  const modeMatch = /(?:^|\s)MODE_FILTER=([^\s"']+)/m.exec(text);
  const hookMatch = /(?:^|\s)IPSET_HOOK=([^\s"']+)/m.exec(text);
  return {
    ipsetFiles: collect("ipset"),
    hostlistFiles: collect("hostlist"),
    modeFilter: modeMatch ? unquote(modeMatch[1]) : null,
    ipsetHook: hookMatch ? unquote(hookMatch[1]) : null,
  };
}

/**
 * Resolve a path the router script refers to. The scripts build their paths
 * from their own directory, so `$IPSET_DIR` and friends become the directory
 * the script lives in.
 */
function resolveRouterPath(raw: string, dir: string): string | null {
  const value = raw
    .replace(/\$\{?IPSET_DIR\}?/g, dir)
    .replace(/\$\{?DIR\}?/g, dir)
    .replace(/\$\(cd "\$IPSET_DIR"; pwd\)/g, dir)
    .replace(/\$\(dirname "\$0"\)/g, dir)
    .trim();
  if (!value || value.includes("*") || !value.includes("/")) return null;
  if (!/\.(lst|list|txt)$/i.test(value)) return null;
  return path.posix.normalize(value);
}

export interface ParsedHookScript {
  dir: string;
  /** Files the hook reads. */
  files: string[];
  /** The nft set the hook fills. */
  setName: string | null;
}

/**
 * Read the list files an IPSET_HOOK script feeds the scope set with. The hook
 * is the authority on which files are in scope, so the panel asks the hook
 * instead of assuming a file name.
 */
export function parseHookScript(text: string, hookFile: string): ParsedHookScript {
  const dir = path.posix.dirname(hookFile);
  const files: string[] = [];
  const catPattern = /\bcat\s+["']([^"']+)["']/g;
  let match: RegExpExecArray | null;
  while ((match = catPattern.exec(text)) !== null) {
    const resolved = resolveRouterPath(match[1], dir);
    if (resolved) files.push(resolved);
  }
  const setMatch = /"\$1"\s*=\s*"([\w.-]+)"/.exec(text);
  return { dir, files: unique(files), setName: setMatch ? setMatch[1] : null };
}

/**
 * Read the list files a resolver script produces. The resolver owns them, so
 * the panel triggers the resolver instead of writing them.
 */
export function parseResolverOutputs(text: string, resolverFile: string): string[] {
  const dir = path.posix.dirname(resolverFile);
  const files: string[] = [];
  const pattern = /^\s*[A-Za-z_][A-Za-z0-9_]*=["']?([^"'\n]+?)["']?\s*$/gm;
  let match: RegExpExecArray | null;
  while ((match = pattern.exec(text)) !== null) {
    const value = match[1].trim();
    if (!/\.(lst|list|txt)$/i.test(value)) continue;
    const resolved = value
      .replace(/\$\{?IPSET_DIR\}?/g, dir)
      .replace(/\$\{?DIR\}?/g, dir);
    if (!resolved.includes("/")) continue;
    files.push(path.posix.normalize(resolved));
  }
  return unique(files);
}

/**
 * Decide how the desync scope is built and who owns which file.
 *
 * The router may run the filter in userspace (nfqws gets `--ipset=` or
 * `--hostlist=`) or in the kernel, where zapret fills an nft set from the
 * files an IPSET_HOOK reads. In the kernel case the hook's files are split by
 * ownership: the files the router-side resolver produces belong to the
 * resolver, the rest (the fleet edge addresses) belong to the panel.
 */
export function deriveRouterPlan(input: {
  config: RouterDesyncConfig;
  hookFiles?: string[];
  resolverScript?: string | null;
  resolverFiles?: string[];
  setName?: string | null;
  tableName?: string | null;
  kernelListFile?: string | null;
}): RouterDesyncPlan {
  const hookFiles = unique(input.hookFiles ?? []);
  const resolverFiles = unique(input.resolverFiles ?? []);
  const setName = input.setName || "zapret";
  const tableName = input.tableName || "zapret";

  if (input.config.ipsetHook && hookFiles.length > 0) {
    const resolverOwned = hookFiles.filter((file) => resolverFiles.includes(file));
    const panelOwned = hookFiles.filter((file) => !resolverFiles.includes(file));
    return {
      mode: "hook",
      hookFile: input.config.ipsetHook,
      hookFiles,
      panelFiles: panelOwned,
      resolverFiles: resolverOwned,
      resolverScript: input.resolverScript ?? null,
      rebuild: "delete-table-restart",
      setName,
      tableName,
      listFile: panelOwned[0] ?? resolverOwned[0] ?? hookFiles[0],
      listKind: "kernel-ipset",
    };
  }

  if (input.config.ipsetFiles.length > 0) {
    const file = input.config.ipsetFiles[0];
    return {
      mode: "userspace-ipset",
      hookFile: null,
      hookFiles: [],
      panelFiles: [file],
      resolverFiles: [],
      resolverScript: null,
      rebuild: "nfqws-reload",
      setName,
      tableName,
      listFile: file,
      listKind: "ipset",
    };
  }

  if (input.config.hostlistFiles.length > 0) {
    const file = input.config.hostlistFiles[0];
    return {
      mode: "userspace-hostlist",
      hookFile: null,
      hookFiles: [],
      panelFiles: [file],
      resolverFiles: [],
      resolverScript: null,
      rebuild: "nfqws-reload",
      setName,
      tableName,
      listFile: file,
      listKind: "hostlist",
    };
  }

  if (input.config.modeFilter === "ipset" && input.kernelListFile) {
    return {
      mode: "userspace-ipset",
      hookFile: null,
      hookFiles: [],
      panelFiles: [input.kernelListFile],
      resolverFiles: [],
      resolverScript: null,
      rebuild: "create-ipset",
      setName,
      tableName,
      listFile: input.kernelListFile,
      listKind: "kernel-ipset",
    };
  }

  return {
    mode: "unknown",
    hookFile: input.config.ipsetHook,
    hookFiles,
    panelFiles: [],
    resolverFiles: [],
    resolverScript: null,
    rebuild: "none",
    setName,
    tableName,
    listFile: "",
    listKind: "unknown",
  };
}

/**
 * Look for the router-side resolver next to the hook: a script that produces
 * one of the files the hook reads. The file name is not assumed — it is
 * discovered, so a renamed resolver keeps working.
 */
async function findResolverScript(hookFile: string, hookFiles: string[]): Promise<{ script: string | null; files: string[] }> {
  const dir = path.posix.dirname(hookFile);
  let listing = "";
  try {
    listing = await routerRead(`ls -1 '${dir}' 2>/dev/null || ls '${dir}' 2>/dev/null || true`);
  } catch {
    return { script: null, files: [] };
  }
  const candidates = listing
    .split("\n")
    .map((line) => line.trim())
    .filter((line) => /^resolve.*\.sh$/.test(line))
    .sort();
  for (const name of candidates) {
    const full = path.posix.join(dir, name);
    let text = "";
    try {
      text = await routerRead(`cat '${full}' 2>/dev/null || true`);
    } catch {
      continue;
    }
    const outputs = parseResolverOutputs(text, full);
    if (outputs.some((file) => hookFiles.includes(file))) return { script: full, files: outputs };
  }
  if (candidates.length === 1) {
    const full = path.posix.join(dir, candidates[0]);
    const text = await routerRead(`cat '${full}' 2>/dev/null || true`).catch(() => "");
    return { script: full, files: parseResolverOutputs(text, full) };
  }
  return { script: null, files: [] };
}

/** The user list file zapret fills the kernel set from (MODE_FILTER=ipset). */
async function readKernelListFile(): Promise<string | null> {
  try {
    const value = await routerRead(
      "sh -c 'ZAPRET_BASE=/opt/zapret; . /opt/zapret/ipset/def.sh >/dev/null 2>&1; printf %s \"$ZIPLIST_USER\"' 2>/dev/null || true",
    );
    const file = value.trim();
    return file && file.startsWith("/") ? file : null;
  } catch {
    return null;
  }
}

/** The nft table the scope set lives in. */
async function readNftTableName(): Promise<string | null> {
  try {
    const value = await routerRead("nft list tables inet 2>/dev/null || true");
    const tables = value
      .split("\n")
      .map((line) => line.trim())
      .filter((line) => line.startsWith("inet "))
      .map((line) => line.replace(/^inet\s+/, "").trim())
      .filter(Boolean);
    return tables.length === 1 ? tables[0] : null;
  } catch {
    return null;
  }
}

/** Read the whole plan from the router's live state. */
export async function readRouterPlan(): Promise<RouterDesyncPlan> {
  const configText = await routerRead("cat /opt/zapret/config 2>/dev/null || true");
  const config = parseZapretConfig(configText);
  let hookFiles: string[] = [];
  let resolverScript: string | null = null;
  let resolverFiles: string[] = [];
  let setName: string | null = null;
  if (config.ipsetHook) {
    const hookText = await routerRead(`cat '${config.ipsetHook}' 2>/dev/null || true`).catch(() => "");
    const hook = parseHookScript(hookText, config.ipsetHook);
    hookFiles = hook.files;
    setName = hook.setName;
    const resolver = await findResolverScript(config.ipsetHook, hookFiles);
    resolverScript = resolver.script;
    resolverFiles = resolver.files;
  }
  const kernelListFile = await readKernelListFile();
  const tableName = await readNftTableName();
  return deriveRouterPlan({ config, hookFiles, resolverScript, resolverFiles, setName, tableName, kernelListFile });
}

// ---------------------------------------------------------------------------
// Status
// ---------------------------------------------------------------------------

export interface RouterDesyncFileState {
  file: string;
  /** Who owns the file: the panel writes it, the router resolver writes it. */
  role: "panel" | "resolver" | "unknown";
  count: number;
  updatedAt: string | null;
  ageSeconds: number | null;
}

export interface RouterDesyncSetState {
  name: string;
  entries: string[];
  count: number;
}

export interface RouterDesyncScopeService {
  id: string;
  label: string;
  /** Where the addresses of this service came from. */
  sources: string[];
  domains: string[];
  addresses: string[];
}

export interface RouterDesyncScope {
  services: RouterDesyncScopeService[];
  edge: { label: string; sources: string[]; addresses: string[] };
}

export interface RouterDesyncJobState {
  running: boolean;
  actor: string | null;
  startedAt: string | null;
  finishedAt: string | null;
  ok: boolean | null;
  message: string | null;
}

export interface RouterDesyncStatus {
  reachable: boolean;
  error: string | null;
  checkedAt: string;
  serviceRunning: boolean | null;
  serviceState: string;
  nfqwsPid: string | null;
  nftDestinationRule: string | null;
  config: RouterDesyncConfig | null;
  plan: RouterDesyncPlan | null;
  /** List file the running nfqws was started with. */
  runningListFile: string | null;
  /** The files the scope is built from. */
  files: RouterDesyncFileState[];
  /** The live nft scope set. */
  set: RouterDesyncSetState | null;
  /** Telegram's DC ranges, read live from the router's own kernel ipset. */
  telegramIpsetMembers: string[];
  scope: RouterDesyncScope | null;
  /** Addresses added/removed in the router scope since the last refresh. */
  change: { added: number; removed: number } | null;
  /** The running or the last finished refresh. */
  job: RouterDesyncJobState | null;
  /** The scope the panel applies: the domains that really need the desync. */
  scopeConfig: RouterDesyncScopeConfig | null;
}

function parseBool(value: string): boolean | null {
  const normalized = value.trim().toLowerCase();
  if (normalized === "running") return true;
  if (normalized === "not running" || normalized === "stopped") return false;
  if (normalized === "inactive") return false;
  return null;
}

/**
 * The nft rule that decides which destinations are handed to the desync.
 * The set is referenced by several rules (the flow-offloading exemption is
 * one of them), so the rule that actually queues the packets wins.
 */
export function extractDestinationRule(nftDump: string): string | null {
  const lines = nftDump.split("\n").map((line) => line.trim());
  const queued = lines.find((line) => line.includes("daddr") && line.includes("queue"));
  const rule = queued ?? lines.find((line) => line.includes("daddr") && line.includes("@zapret"));
  return rule ? rule.replace(/\s+/g, " ") : null;
}

/** The elements of an nft set: plain addresses, prefixes and merged ranges. */
export function parseNftSetElements(dump: string): string[] {
  const match = /elements\s*=\s*\{([\s\S]*?)\}/.exec(dump);
  if (!match) return [];
  return unique(
    match[1]
      .split(",")
      .map((value) => value.trim())
      .filter(Boolean),
  );
}

async function readNftSet(tableName: string, setName: string): Promise<RouterDesyncSetState | null> {
  const dump = await routerRead(`nft list set inet ${tableName} ${setName} 2>/dev/null || true`).catch(() => "");
  if (!dump.includes("set ")) return null;
  const entries = parseNftSetElements(dump);
  return { name: setName, entries, count: entries.length };
}

async function readFileMtime(file: string): Promise<number | null> {
  try {
    const value = await routerRead(`date -r '${file}' +%s 2>/dev/null || true`);
    const seconds = Number(value.trim());
    return Number.isFinite(seconds) && seconds > 0 ? seconds : null;
  } catch {
    return null;
  }
}

async function readFileState(file: string, role: RouterDesyncFileState["role"]): Promise<RouterDesyncFileState> {
  const raw = await routerRead(`cat '${file}' 2>/dev/null || true`).catch(() => "");
  const entries = normalizeListEntries(raw);
  const mtime = await readFileMtime(file);
  return {
    file,
    role,
    count: entries.length,
    updatedAt: mtime ? new Date(mtime * 1000).toISOString() : null,
    ageSeconds: mtime ? Math.max(0, Math.round(Date.now() / 1000 - mtime)) : null,
  };
}

/** Telegram's DC ranges, already maintained on the router as an ipset. */
async function readTelegramIpsetMembers(): Promise<string[]> {
  try {
    const value = await routerRead("ipset list telegram_v4 2>/dev/null || true");
    return unique(
      value
        .split("\n")
        .filter((line) => /^\d+\.\d+\.\d+\.\d+(\/\d+)?$/.test(line.trim()))
        .map((line) => line.trim()),
    );
  } catch {
    return [];
  }
}

/** Read the live state of the router's desync. Never throws. */
export async function readRouterDesyncStatus(): Promise<RouterDesyncStatus> {
  const checkedAt = new Date().toISOString();
  const base: RouterDesyncStatus = {
    reachable: false,
    error: null,
    checkedAt,
    serviceRunning: null,
    serviceState: "unknown",
    nfqwsPid: null,
    nftDestinationRule: null,
    config: null,
    plan: null,
    runningListFile: null,
    files: [],
    set: null,
    telegramIpsetMembers: [],
    scope: null,
    change: null,
    job: null,
    scopeConfig: null,
  };

  let head: string;
  try {
    head = await routerRead(
      [
        "echo '==SERVICE=='",
        "/etc/init.d/zapret status 2>&1 || true",
        "echo '==PID=='",
        "pidof nfqws 2>/dev/null || true",
        "echo '==NFT=='",
        "nft list table inet zapret 2>&1 || true",
        "echo '==CONFIG=='",
        "cat /opt/zapret/config 2>&1 || true",
        "echo '==END=='",
      ].join("; "),
    );
  } catch (error: unknown) {
    return { ...base, error: error instanceof Error ? error.message : String(error) };
  }

  const section = (name: string): string => {
    const match = new RegExp(`^==${name}==$([\\s\\S]*?)^==(?:END|[A-Z]+)==$`, "m").exec(head);
    return (match?.[1] || "").trim();
  };

  const configText = section("CONFIG");
  const config = parseZapretConfig(configText);
  const nftDump = section("NFT");
  const serviceState = section("SERVICE").split("\n")[0]?.trim() || "unknown";
  const pid = section("PID").split(/\s+/).filter(Boolean).join(" ") || null;

  let runningListFile: string | null = null;
  if (pid) {
    try {
      const cmdline = await routerRead(`tr '\\0' ' ' < /proc/${pid.split(" ")[0]}/cmdline 2>/dev/null || true`);
      const match = /--(?:ipset|hostlist)=(\S+)/.exec(cmdline);
      runningListFile = match ? match[1] : null;
    } catch {
      runningListFile = null;
    }
  }

  let plan: RouterDesyncPlan | null = null;
  try {
    plan = await readRouterPlan();
  } catch {
    plan = null;
  }

  const files: RouterDesyncFileState[] = [];
  for (const file of plan?.hookFiles.length ? plan.hookFiles : plan?.panelFiles ?? []) {
    const role: RouterDesyncFileState["role"] = plan?.resolverFiles.includes(file)
      ? "resolver"
      : plan?.panelFiles.includes(file)
        ? "panel"
        : "unknown";
    files.push(await readFileState(file, role));
  }

  const set = plan ? await readNftSet(plan.tableName, plan.setName) : null;

  const telegramIpsetMembers = await readTelegramIpsetMembers();
  const scope = await loadScopeState();
  const change = scope && set ? diffAddresses(scope.setEntries ?? [], set.entries) : null;
  const scopeConfig = await loadScopeConfig().catch(() => null);

  const status: RouterDesyncStatus = {
    ...base,
    reachable: true,
    serviceRunning: parseBool(serviceState),
    serviceState,
    nfqwsPid: pid,
    nftDestinationRule: extractDestinationRule(nftDump),
    config,
    plan,
    runningListFile,
    files,
    set,
    telegramIpsetMembers,
    scope,
    change,
    job: await loadJobState(),
    scopeConfig,
  };
  // The main admin page must not wait for an SSH round trip to the router, so
  // the last known state is cached here and read from disk by the board.
  await saveStatusCache(status).catch(() => undefined);
  return status;
}

/**
 * The last known state, read from the cache. The board shows this instead of
 * asking the router, so opening the admin page stays fast.
 */
export async function readCachedRouterDesyncStatus(): Promise<RouterDesyncStatus | null> {
  try {
    return JSON.parse(await readFile(statusCachePath(), "utf8")) as RouterDesyncStatus;
  } catch {
    return null;
  }
}

async function saveStatusCache(status: RouterDesyncStatus): Promise<void> {
  const file = statusCachePath();
  await mkdir(path.dirname(file), { recursive: true });
  await writeFile(file, `${JSON.stringify(status, null, 1)}\n`, "utf8");
}

// ---------------------------------------------------------------------------
// Scope: which services are blocked, and which addresses they cover
// ---------------------------------------------------------------------------

export const SCOPE_SOURCE_EDGE = "edge list";
export const SCOPE_SOURCE_SERVICE = "resolved service list";
export const SCOPE_SOURCE_POLICY = "smartdns policy";
export const SCOPE_SOURCE_SNI = "edge SNI route";
export const SCOPE_SOURCE_ALLOWLIST = "DNS allow-list";
export const SCOPE_SOURCE_TELEGRAM = "router ipset telegram_v4";

/** Sources can be narrowed with VPN_PANEL_DESYNC_SCOPE=catalog|all. */
function scopeSources(): Set<string> {
  const configured = (process.env.VPN_PANEL_DESYNC_SCOPE || "all").trim().toLowerCase();
  if (configured === "catalog") {
    return new Set([SCOPE_SOURCE_EDGE, SCOPE_SOURCE_SERVICE, SCOPE_SOURCE_TELEGRAM]);
  }
  return new Set([
    SCOPE_SOURCE_EDGE,
    SCOPE_SOURCE_SERVICE,
    SCOPE_SOURCE_POLICY,
    SCOPE_SOURCE_SNI,
    SCOPE_SOURCE_ALLOWLIST,
    SCOPE_SOURCE_TELEGRAM,
  ]);
}

function normalizeDomain(value: string): string {
  return value.trim().toLowerCase().replace(/^\.+/, "").replace(/\.+$/, "");
}

async function loadOptionalSecureConfig(): Promise<SecureConfig | undefined> {
  const file = process.env.VPN_PANEL_SECURE_CONFIG || "/etc/vpn-panel/secure.json";
  try {
    return await loadSecureConfig(file);
  } catch {
    return undefined;
  }
}

/** The panel's own view of the fleet edge targets. */
async function loadEdgeTargets(): Promise<SmartEdgeTarget[]> {
  const secure = await loadOptionalSecureConfig();
  const config = await loadSmartEdgeConfig(secure);
  return config.targets;
}

/**
 * The services the operator's DPI blocks, with the domains that belong to
 * each of them. Every list here already exists in the panel:
 *
 *   - vpn-testing/restricted-services.json — the reviewed service catalog
 *   - the live SmartDNS policy — the domain list the edge policy is built from
 *   - smart-edge-config.ts specialRoutes — the SNI routes of the edge targets
 *   - the SmartDNS allow-list — the domains the operator's clients ask for
 */
export async function collectScopeDomains(): Promise<{
  services: Array<{ id: string; label: string; source: string; domains: string[] }>;
  edge: { label: string; domains: string[]; hosts: string[] };
}> {
  const sources = scopeSources();
  const services: Array<{ id: string; label: string; source: string; domains: string[] }> = [];
  const seen = new Set<string>();

  const addService = (id: string, label: string, source: string, domains: string[]): void => {
    const clean = unique(domains.map(normalizeDomain).filter(Boolean));
    if (!clean.length) return;
    const key = `${id}:${source}`;
    if (seen.has(key)) return;
    seen.add(key);
    services.push({ id, label, source, domains: clean });
  };

  if (sources.has(SCOPE_SOURCE_SERVICE)) {
    const catalog = await loadRestrictedServicesCatalog();
    for (const service of catalog.services) {
      if (service.route === "monitor") continue;
      addService(service.id, service.label, SCOPE_SOURCE_SERVICE, service.domains);
    }
  }

  if (sources.has(SCOPE_SOURCE_POLICY)) {
    const policy = await loadSmartDnsPolicy();
    const routed = policy.rules
      .filter((rule) => rule.through.some((target) => target === "vpn2" || target === "vusa"))
      .map((rule) => normalizeDomain(rule.text));
    addService("smartdns-policy", "SmartDNS policy (VPN-routed)", SCOPE_SOURCE_POLICY, routed);
  }

  if (sources.has(SCOPE_SOURCE_SNI)) {
    const targets = await loadEdgeTargets();
    for (const target of targets) {
      const domains = target.specialRoutes.map((route) => normalizeDomain(route.sni));
      addService(`sni-${target.id}`, `${target.label} — SNI routes`, SCOPE_SOURCE_SNI, domains);
    }
  }

  if (sources.has(SCOPE_SOURCE_ALLOWLIST)) {
    const client = new SmartDnsClient();
    if (client.isConfigured) {
      try {
        const snapshot = await client.listAllow();
        const domains = snapshot.allowed.map((entry) => entry.domain || "").filter(Boolean);
        addService("dns-allowlist", "DNS allow-list domains", SCOPE_SOURCE_ALLOWLIST, domains);
      } catch {
        /* the gateway is optional; the other sources still apply */
      }
    }
  }

  const targets = await loadEdgeTargets();
  const edge = {
    label: targets.map((target) => target.label).join(", ") || "Fleet edges",
    domains: unique(targets.flatMap((target) => target.ownSni.map(normalizeDomain))),
    hosts: unique(targets.map((target) => normalizeDomain(target.sshHost))),
  };

  return { services, edge };
}

/**
 * The resolver script that runs on the router.
 *
 * The script is piped into the router's shell over stdin, so no quoting
 * hazard exists between the two hosts; the domains travel as arguments.
 * The resolver is a public one on purpose: the fleet resolver answers the
 * DPI-blocked services with a synthetic address, and that address must never
 * reach the desync list.
 */
const ROUTER_RESOLVE_SCRIPT = `i=0
for d in "$@"; do
  [ -n "$d" ] || continue
  (
    nslookup "$d" 8.8.8.8 2>/dev/null \\
      | grep -oE "Address: [0-9]+\\.[0-9]+\\.[0-9]+\\.[0-9]+$" \\
      | grep -oE "[0-9]+\\.[0-9]+\\.[0-9]+\\.[0-9]+$" \\
      | while IFS= read -r ip; do echo "$d $ip"; done
  ) < /dev/null &
  i=$((i + 1))
  if [ $((i % 12)) -eq 0 ]; then wait; fi
done
wait
`;

/**
 * Ask the router to resolve the domains, so the admin page can show the
 * addresses of every protected service. The router is the right place for
 * it: the fleet resolver answers blocked services with a synthetic address
 * that must never enter the desync list, and the router reaches a public
 * resolver directly.
 *
 * These addresses are for the per-service view only — the scope set itself is
 * built by the router's own resolver.
 */
export async function resolveDomainsOnRouter(domains: string[]): Promise<Map<string, string[]>> {
  const result = new Map<string, string[]>();
  const list = unique(domains.map(normalizeDomain).filter(Boolean));
  if (!list.length) return result;

  // The domains are a closed set of hostnames (letters, digits, dots and
  // dashes), so they can be passed as plain shell words.
  const words = list.map((domain) => (/^[a-z0-9.-]+$/.test(domain) ? domain : "")).filter(Boolean);
  if (!words.length) return result;

  const { stdout } = await routerExec(`sh -s -- ${words.join(" ")}`, ROUTER_RESOLVE_SCRIPT, 180_000);
  for (const line of stdout.split("\n")) {
    const [domain, ip] = line.trim().split(/\s+/);
    if (!domain || !ip) continue;
    const key = normalizeDomain(domain);
    const current = result.get(key) ?? [];
    current.push(ip);
    result.set(key, unique(current));
  }
  return result;
}

// ---------------------------------------------------------------------------
// State, audit log and the refresh job
// ---------------------------------------------------------------------------

export interface RouterDesyncScopeState {
  updatedAt: string;
  mode: RouterDesyncPlanMode;
  listFile: string;
  listKind: RouterDesyncListKind;
  lastResult: string;
  /** The content the panel wrote into its own list file. */
  lastWritten: string[];
  /** The scope set after the last refresh. */
  setEntries: string[];
  services: RouterDesyncScopeService[];
  edge: { label: string; sources: string[]; addresses: string[] };
}

export interface RouterDesyncRefreshResult {
  ok: boolean;
  changed: boolean;
  mode: RouterDesyncPlanMode;
  listFile: string;
  listKind: RouterDesyncListKind;
  addresses: number;
  domains: number;
  writtenAt: string | null;
  message: string;
  error?: string;
  services?: RouterDesyncScopeService[];
  steps?: string[];
}

export function scopeStatePath(): string {
  return process.env.VPN_PANEL_DESYNC_STATE || path.join(process.cwd(), "data", "router-desync-state.json");
}

export function auditLogPath(): string {
  return process.env.VPN_PANEL_DESYNC_AUDIT_LOG || path.join(process.cwd(), "logs", "router-desync", "actions.log");
}

export function jobStatePath(): string {
  return process.env.VPN_PANEL_DESYNC_JOB || path.join(process.cwd(), "data", "router-desync-job.json");
}

// ---------------------------------------------------------------------------
// The scope: the domains that really need the desync
// ---------------------------------------------------------------------------

/**
 * The scope is the list of domains the desync is applied to.
 *
 * It is NOT the list of domains the fleet routes through the VPN: the desync
 * only pays off where the network actually blocks something. A domain that
 * passes without the desync must stay out of the scope — desyncing a working
 * connection adds latency to it and to everything that shares its addresses.
 *
 * The list was measured on the home WAN (2026-10-25): every domain was
 * fetched directly, with the real address and the real SNI, with the desync
 * off and then on. Only the domains the desync measurably fixed stayed.
 */
export interface RouterDesyncScopeConfig {
  updatedAt: string;
  /** The domains the desync is applied to. */
  domains: string[];
  /** Where the list came from. */
  source: string;
}

/** The measured scope of the home router (2026-10-25). */
export const DEFAULT_SCOPE_DOMAINS = [
  "discord.com",
  "discordapp.com",
  "discord.gg",
  "discord-attachments-uploads-prd.storage.googleapis.com",
];

export function scopeConfigPath(): string {
  return process.env.VPN_PANEL_DESYNC_SCOPE || path.join(process.cwd(), "data", "router-desync-scope.json");
}

export function statusCachePath(): string {
  return process.env.VPN_PANEL_DESYNC_STATUS_CACHE || path.join(process.cwd(), "data", "router-desync-status.json");
}

/**
 * Normalize a scope list: trim, drop comments and empties, drop anything that
 * is not a plain hostname, dedupe and sort. The list comes from a text field,
 * so it may hold anything the operator typed.
 */
export function normalizeScopeDomains(raw: string | string[]): string[] {
  const values = Array.isArray(raw) ? raw : raw.split(/[\s,;]+/);
  return unique(
    values
      .map((value) => value.trim().toLowerCase())
      .map((value) => value.replace(/^[a-z]+:\/\//, "").split("/")[0])
      .filter((value) => value.length > 0 && !value.startsWith("#"))
      .filter((value) => /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/.test(value)),
  ).sort();
}

/**
 * The scope of the panel. A panel without a scope file falls back to the
 * measured default, so a fresh install behaves like the measured one.
 */
export async function loadScopeConfig(): Promise<RouterDesyncScopeConfig> {
  try {
    const parsed = JSON.parse(await readFile(scopeConfigPath(), "utf8")) as Partial<RouterDesyncScopeConfig>;
    return {
      updatedAt: typeof parsed.updatedAt === "string" ? parsed.updatedAt : new Date().toISOString(),
      domains: normalizeScopeDomains(parsed.domains ?? []),
      source: typeof parsed.source === "string" ? parsed.source : "measured",
    };
  } catch (error: unknown) {
    if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
    return { updatedAt: new Date().toISOString(), domains: normalizeScopeDomains(DEFAULT_SCOPE_DOMAINS), source: "measured (default)" };
  }
}

export async function saveScopeConfig(domains: string[], source = "manual"): Promise<RouterDesyncScopeConfig> {
  const config: RouterDesyncScopeConfig = {
    updatedAt: new Date().toISOString(),
    domains: normalizeScopeDomains(domains),
    source,
  };
  const file = scopeConfigPath();
  await mkdir(path.dirname(file), { recursive: true });
  await writeFile(file, `${JSON.stringify(config, null, 2)}\n`, "utf8");
  return config;
}

/**
 * The file the router-side resolver reads the scope domains from. It lives
 * next to the resolver, so a renamed resolver keeps working.
 */
export function routerScopeFile(plan: RouterDesyncPlan): string | null {
  const dir = plan.resolverScript
    ? path.posix.dirname(plan.resolverScript)
    : plan.hookFile
      ? path.posix.dirname(plan.hookFile)
      : null;
  if (!dir) return null;
  return path.posix.join(dir, "desync-domains.lst");
}

async function loadScopeState(): Promise<(RouterDesyncScopeState & { lastWritten?: string[] }) | null> {
  try {
    const parsed = JSON.parse(await readFile(scopeStatePath(), "utf8")) as RouterDesyncScopeState;
    return parsed;
  } catch (error: unknown) {
    if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
    return null;
  }
}

async function saveScopeState(state: RouterDesyncScopeState): Promise<void> {
  const file = scopeStatePath();
  await mkdir(path.dirname(file), { recursive: true });
  await writeFile(file, `${JSON.stringify(state, null, 2)}\n`, "utf8");
}

async function loadJobState(): Promise<RouterDesyncJobState | null> {
  try {
    return JSON.parse(await readFile(jobStatePath(), "utf8")) as RouterDesyncJobState;
  } catch {
    return null;
  }
}

async function saveJobState(job: RouterDesyncJobState): Promise<void> {
  const file = jobStatePath();
  await mkdir(path.dirname(file), { recursive: true });
  await writeFile(file, `${JSON.stringify(job, null, 2)}\n`, "utf8");
}

/** Trim, drop empties and sort — the canonical form of a list file. */
export function normalizeListEntries(raw: string): string[] {
  return unique(
    raw
      .split("\n")
      .map((line) => line.trim())
      .filter((line) => line && !line.startsWith("#")),
  ).sort();
}

export function diffAddresses(previous: string[], current: string[]): { added: number; removed: number } {
  const before = new Set(previous);
  const after = new Set(current);
  let added = 0;
  let removed = 0;
  for (const value of after) if (!before.has(value)) added += 1;
  for (const value of before) if (!after.has(value)) removed += 1;
  return { added, removed };
}

// ---------------------------------------------------------------------------
// The scope refresher
// ---------------------------------------------------------------------------

/**
 * Upload the list to the router: the content is written to a temp file next
 * to the target and renamed into place, so the desync never reads a partial
 * list.
 */
async function uploadList(file: string, content: string[]): Promise<void> {
  const temp = `${file}.panel-new`;
  const command = `umask 022; cat > '${temp}' && mv -f '${temp}' '${file}'`;
  const { code, stderr } = await routerExec(command, `${content.join("\n")}\n`, WRITE_TIMEOUT_MS);
  if (code !== 0) {
    throw new Error(`router rejected the list write: ${(stderr || "").trim() || `exit ${code}`}`);
  }
}

/** Write a list file only when its content really changed. */
async function writeListIfChanged(file: string, content: string[]): Promise<boolean> {
  const wanted = unique(content.map((value) => value.trim()).filter(Boolean)).sort();
  const current = normalizeListEntries(await routerRead(`cat '${file}' 2>/dev/null || true`).catch(() => ""));
  if (current.length === wanted.length && current.every((value, index) => value === wanted[index])) return false;
  await uploadList(file, wanted);
  return true;
}

/** The public addresses of the fleet edge targets. */
async function edgePublicAddresses(): Promise<string[]> {
  const targets = await loadEdgeTargets();
  return unique(targets.map((target) => target.publicIp).filter(Boolean));
}

/** Keep a copy of the resolver's lists, so a failed run cannot empty them. */
async function backupResolverFiles(files: string[]): Promise<string[]> {
  const backups: string[] = [];
  for (const file of files) {
    const backup = `${file}.panel-backup`;
    const { code } = await routerExec(`cp -f '${file}' '${backup}' 2>/dev/null || true`, "", READ_TIMEOUT_MS);
    if (code === 0) backups.push(`${file}:${backup}`);
  }
  return backups;
}

async function restoreResolverFiles(backups: string[]): Promise<void> {
  for (const entry of backups) {
    const [file, backup] = entry.split(":");
    if (!file || !backup) continue;
    await routerExec(`mv -f '${backup}' '${file}' 2>/dev/null || true`, "", READ_TIMEOUT_MS).catch(() => undefined);
  }
}

/**
 * Rebuild the scope set so the running desync uses the new content.
 *
 * In kernel mode zapret fills the nft set from the hook's files, and it only
 * does that when the set does not exist yet — an existing set keeps its old
 * content. The set is therefore rebuilt by deleting the nft table and
 * restarting zapret: zapret recreates the table, the hook fills the set and
 * the rules come back. The desync drops out for a couple of seconds while
 * that happens.
 *
 * A stopped desync stays stopped: the files are updated, but the table is
 * left alone, so a scheduled refresh cannot silently bring the desync back up.
 * The next start rebuilds the set from the current files.
 */
async function rebuildScopeSet(plan: RouterDesyncPlan, serviceRunning: boolean | null): Promise<string> {
  if (await ownerDisabledDesync()) return "desync is disabled by the owner";
  if (plan.rebuild === "delete-table-restart") {
    if (serviceRunning !== true) {
      return "the desync is stopped — the scope files are updated, the live set is rebuilt on the next start";
    }
    const { code, stderr } = await routerExec(
      `nft delete table inet ${plan.tableName} 2>/dev/null; /etc/init.d/zapret restart`,
      "",
      RESTART_TIMEOUT_MS,
    );
    if (code !== 0) {
      throw new Error(`the router could not rebuild the scope set: ${(stderr || "").trim() || `exit ${code}`}`);
    }
    return `rebuilt the scope set (nft table deleted, zapret restarted — the desync dropped for a couple of seconds)`;
  }
  if (plan.rebuild === "create-ipset") {
    await routerExec("/opt/zapret/ipset/create_ipset.sh >/dev/null 2>&1 || true", "", WRITE_TIMEOUT_MS);
    return "reloaded the scope set with zapret's own script";
  }
  return "the running nfqws re-reads the list file on change";
}

/**
 * Rebuild the desync scope.
 *
 * The scope set must hold the fleet edge addresses and the real addresses of
 * the services the operator's DPI blocks by SNI. The panel writes the edge
 * addresses itself; the router-side resolver owns the resolved service
 * addresses and is triggered from here. Afterwards the set is rebuilt and the
 * result is checked, so a failed refresh never leaves the desync without a
 * scope.
 */
export async function refreshRouterDesyncList(
  options: { actor: string; dryRun?: boolean } = { actor: "unknown" },
): Promise<RouterDesyncRefreshResult> {
  const actor = options.actor || "unknown";
  const steps: string[] = [];
  const before = await readRouterDesyncStatus();
  await saveJobState({
    running: true,
    actor,
    startedAt: new Date().toISOString(),
    finishedAt: null,
    ok: null,
    message: "refreshing the desync scope…",
  });

  const fail = async (message: string, error?: string): Promise<RouterDesyncRefreshResult> => {
    await audit({ actor, action: "refresh-list", ok: false, before, after: before, message });
    await saveJobState({
      running: false,
      actor,
      startedAt: before.checkedAt,
      finishedAt: new Date().toISOString(),
      ok: false,
      message,
    });
    return {
      ok: false,
      changed: false,
      mode: before.plan?.mode ?? "unknown",
      listFile: before.plan?.listFile ?? "",
      listKind: before.plan?.listKind ?? "unknown",
      addresses: 0,
      domains: 0,
      writtenAt: null,
      message: `refresh failed: ${message}`,
      error: error ?? message,
      steps,
    };
  };

  try {
    const plan = before.plan ?? (await readRouterPlan());
    if (plan.mode === "unknown" || !plan.listFile) {
      return await fail("the router config does not reference an address list — nothing to refresh");
    }

    // 1. The panel's own list file: the fleet edge addresses.
    const edgeAddresses = await edgePublicAddresses();
    for (const file of plan.panelFiles) {
      const written = options.dryRun
        ? false
        : await writeListIfChanged(file, edgeAddresses);
      steps.push(
        written
          ? `wrote ${edgeAddresses.length} edge addresses to ${file}`
          : `${file} already holds the ${edgeAddresses.length} edge addresses`,
      );
    }

    // 2. The scope domains: the router-side resolver resolves exactly these.
    //    The panel owns the list, so a refresh always reproduces the scope the
    //    operator sees in the admin UI.
    const scopeConfig = await loadScopeConfig();
    const scopeFile = routerScopeFile(plan);
    if (scopeFile) {
      const written = options.dryRun
        ? false
        : await writeListIfChanged(scopeFile, scopeConfig.domains);
      steps.push(
        written
          ? `wrote ${scopeConfig.domains.length} scope domains to ${scopeFile}`
          : `${scopeFile} already holds the ${scopeConfig.domains.length} scope domains`,
      );
    } else {
      steps.push("no scope file could be derived from the router plan — the router keeps its own list");
    }

    // 3. The router-side resolver owns the resolved service addresses.
    if (plan.resolverScript) {
      const backups = await backupResolverFiles(plan.resolverFiles);
      const result = await routerExec(`sh '${plan.resolverScript}'`, "", RESOLVER_TIMEOUT_MS);
      if (result.code !== 0) {
        await restoreResolverFiles(backups);
        const detail = (result.stderr || result.stdout || "").trim().split("\n").pop() || `exit ${result.code}`;
        return await fail(`the router resolver failed: ${detail}`);
      }
      const counters = result.stdout
        .split("\n")
        .map((line) => line.trim())
        .filter(Boolean)
        .join(", ");
      steps.push(`router resolver ${plan.resolverScript}: ${counters || "done"}`);
      for (const file of plan.resolverFiles) {
        const entries = normalizeListEntries(await routerRead(`cat '${file}' 2>/dev/null || true`).catch(() => ""));
        if (!entries.length) {
          await restoreResolverFiles(backups);
          return await fail(`${file} is empty after the resolver run — the previous list was restored`);
        }
      }
    }

    // 4. Rebuild the set so the running desync uses the new content.
    steps.push(await rebuildScopeSet(plan, before.serviceRunning));

    const after = await readRouterDesyncStatus();
    if (!after.reachable) {
      return await fail("the router became unreachable during the refresh");
    }
    if (before.serviceRunning === true && after.serviceRunning !== true) {
      return await fail("zapret stopped during the refresh");
    }
    if (after.serviceRunning === true && (!after.set || after.set.count === 0)) {
      return await fail("the scope set is empty after the refresh");
    }

    // 4. The per-service view: which addresses each protected service has.
    const { services: domainServices, edge } = await collectScopeDomains();
    const domains = unique([...domainServices.flatMap((service) => service.domains), ...edge.domains, ...edge.hosts]);
    const resolved = await resolveDomainsOnRouter(domains);
    const telegramMembers = after.telegramIpsetMembers;
    const scopeServices: RouterDesyncScopeService[] = [];
    for (const service of domainServices) {
      const addresses = unique(service.domains.flatMap((domain) => resolved.get(domain) ?? []));
      const sources = [service.source];
      const scoped = service.id === "telegram" && telegramMembers.length
        ? { ...service, addresses: unique([...addresses, ...telegramMembers]), sources: [...sources, SCOPE_SOURCE_TELEGRAM] }
        : { ...service, addresses, sources };
      scopeServices.push({
        id: scoped.id,
        label: scoped.label,
        sources: unique(scoped.sources),
        domains: scoped.domains,
        addresses: scoped.addresses,
      });
    }
    const edgeAddressesFull = unique([
      ...edgeAddresses,
      ...edge.domains.flatMap((domain) => resolved.get(domain) ?? []),
      ...edge.hosts.flatMap((host) => resolved.get(host) ?? []),
    ]);

    const writtenAt = new Date().toISOString();
    const setEntries = after.set?.entries ?? [];
    await saveScopeState({
      updatedAt: writtenAt,
      mode: plan.mode,
      listFile: plan.listFile,
      listKind: plan.listKind,
      lastResult: "refreshed",
      lastWritten: edgeAddresses,
      setEntries,
      services: scopeServices,
      edge: { label: edge.label, sources: [SCOPE_SOURCE_EDGE], addresses: edgeAddressesFull },
    });

    const message = `scope refreshed: ${setEntries.length} addresses in the ${after.set?.name ?? plan.setName} set`;
    await audit({ actor, action: "refresh-list", ok: true, before, after, message });
    await saveJobState({
      running: false,
      actor,
      startedAt: before.checkedAt,
      finishedAt: writtenAt,
      ok: true,
      message,
    });
    return {
      ok: true,
      changed: true,
      mode: plan.mode,
      listFile: plan.listFile,
      listKind: plan.listKind,
      addresses: setEntries.length,
      domains: domains.length,
      writtenAt,
      message,
      services: scopeServices,
      steps,
    };
  } catch (error: unknown) {
    const message = error instanceof Error ? error.message : String(error);
    return await fail(message, message);
  }
}

/**
 * Start a refresh in the background. The router-side resolver needs a few
 * minutes, so the request must not wait for it — the admin page shows the
 * running job instead.
 */
export async function startRouterDesyncRefresh(actor: string): Promise<{ started: boolean; message: string }> {
  const job = await loadJobState();
  if (job?.running) {
    return { started: false, message: "a refresh is already running" };
  }
  void refreshRouterDesyncList({ actor }).catch(() => undefined);
  return {
    started: true,
    message: "refresh started — the router resolver needs a few minutes, reload the page to follow it",
  };
}

// ---------------------------------------------------------------------------
// Control
// ---------------------------------------------------------------------------

export type RouterDesyncAction = "start" | "stop" | "reload";

export interface RouterDesyncActionResult {
  ok: boolean;
  action: RouterDesyncAction;
  message: string;
  before: RouterDesyncStatus;
  after: RouterDesyncStatus;
}

/**
 * Start, stop or reload the desync on the router.
 *
 * `stop` removes the whole zapret nft table on purpose: stopping only the
 * daemons would leave the nfqueue rule in place with nobody listening, and
 * the queued packets would be dropped.
 */
export async function runRouterDesyncAction(action: RouterDesyncAction, actor: string): Promise<RouterDesyncActionResult> {
  const before = await readRouterDesyncStatus();
  if (action !== "stop" && await ownerDisabledDesync()) {
    return { ok: false, action, message: "desync is disabled by the owner", before, after: before };
  }
  const command = action === "start" ? "start" : action === "stop" ? "stop" : "restart";
  try {
    // A start must not reuse a stale scope set: zapret fills the set only when
    // the nft table does not exist yet, so the table is deleted before the
    // start and the hook fills the set from the current files.
    const prefix = action === "start" ? `nft delete table inet ${before.plan?.tableName || "zapret"} 2>/dev/null; ` : "";
    await routerRead(`${prefix}/etc/init.d/zapret ${command} 2>&1 || true`, 60_000);
    await new Promise((resolve) => setTimeout(resolve, 2000));
    const after = await readRouterDesyncStatus();
    const message = `zapret ${command}: ${after.serviceRunning ? "running" : "stopped"}`;
    await audit({ actor, action, ok: true, before, after, message });
    return { ok: true, action, message, before, after };
  } catch (error: unknown) {
    const message = error instanceof Error ? error.message : String(error);
    await audit({ actor, action, ok: false, before, after: before, message });
    return { ok: false, action, message, before, after: before };
  }
}

// ---------------------------------------------------------------------------
// Audit log
// ---------------------------------------------------------------------------

export interface RouterDesyncAuditEntry {
  ts: string;
  actor: string;
  action: string;
  ok: boolean;
  message: string;
  durationMs?: number;
  before: {
    serviceRunning: boolean | null;
    nfqwsPid: string | null;
    listFile: string | null;
    listCount: number | null;
    listUpdatedAt: string | null;
    setCount: number | null;
  };
  after: {
    serviceRunning: boolean | null;
    nfqwsPid: string | null;
    listFile: string | null;
    listCount: number | null;
    listUpdatedAt: string | null;
    setCount: number | null;
  };
}

function auditSnapshot(status: RouterDesyncStatus): RouterDesyncAuditEntry["before"] {
  const primary = status.files[0];
  return {
    serviceRunning: status.serviceRunning,
    nfqwsPid: status.nfqwsPid,
    listFile: primary?.file ?? status.plan?.listFile ?? null,
    listCount: primary?.count ?? status.set?.count ?? null,
    listUpdatedAt: primary?.updatedAt ?? null,
    setCount: status.set?.count ?? null,
  };
}

/**
 * Append the action to the server-side audit log. Nothing secret is written:
 * the log holds the actor, the action and the desync state around it.
 */
export async function audit(input: {
  actor: string;
  action: string;
  ok: boolean;
  before: RouterDesyncStatus;
  after: RouterDesyncStatus;
  message: string;
  durationMs?: number;
}): Promise<void> {
  const entry: RouterDesyncAuditEntry = {
    ts: new Date().toISOString(),
    actor: input.actor,
    action: input.action,
    ok: input.ok,
    message: input.message,
    ...(input.durationMs === undefined ? {} : { durationMs: input.durationMs }),
    before: auditSnapshot(input.before),
    after: auditSnapshot(input.after),
  };
  const file = auditLogPath();
  await mkdir(path.dirname(file), { recursive: true });
  await writeFile(file, `${JSON.stringify(entry)}\n`, { flag: "a", mode: 0o600 });
  console.log(`router-desync ${input.action} by ${input.actor}: ${input.ok ? "ok" : "failed"} — ${input.message}`);
}

// ---------------------------------------------------------------------------
// Admin page
// ---------------------------------------------------------------------------

function formatAge(seconds: number | null): string {
  if (seconds === null) return "unknown";
  if (seconds < 90) return `${seconds}s ago`;
  if (seconds < 5400) return `${Math.round(seconds / 60)} min ago`;
  if (seconds < 172800) return `${Math.round(seconds / 3600)} h ago`;
  return `${Math.round(seconds / 86400)} d ago`;
}

function addressList(addresses: string[], limit = 24): string {
  if (!addresses.length) return `<span class="muted">none</span>`;
  const shown = addresses.slice(0, limit).map((value) => `<code>${escapeHtml(value)}</code>`).join(", ");
  const rest = addresses.length > limit ? ` <span class="muted">+${addresses.length - limit} more</span>` : "";
  return `${shown}${rest}`;
}

function serviceRow(service: RouterDesyncScopeService): string {
  const sources = service.sources.map((source) => `<span class="tag tag-info">${escapeHtml(source)}</span>`).join(" ");
  const addresses = addressList(service.addresses);
  return `<tr>
      <td>${escapeHtml(service.label)}<div class="muted" style="font-size:12px">${escapeHtml(service.id)}</div></td>
      <td>${sources}</td>
      <td style="font-size:12px">${escapeHtml(String(service.domains.length))} domains</td>
      <td style="font-size:12px">${escapeHtml(String(service.addresses.length))} addresses<div>${addresses}</div></td>
    </tr>`;
}

function fileRow(file: RouterDesyncFileState): string {
  const role = file.role === "panel" ? "written by the panel" : file.role === "resolver" ? "written by the router resolver" : "unknown owner";
  return `<tr>
      <td><code>${escapeHtml(file.file)}</code><div class="muted" style="font-size:12px">${escapeHtml(role)}</div></td>
      <td style="font-size:12px">${escapeHtml(String(file.count))} entries</td>
      <td style="font-size:12px">${escapeHtml(file.updatedAt || "unknown")}<div class="muted">${escapeHtml(formatAge(file.ageSeconds))}</div></td>
    </tr>`;
}

/** The admin page: live state, the protected scope and the controls. */
export function routerDesyncPage(status: RouterDesyncStatus, message?: string | null): string {
  if (!status.reachable) {
    return page(
      "Router DPI desync",
      adminLayout(
        "/admin/router/desync",
        `<section class="hero">
           <div><a href="/admin">← Administration</a><h1>Router DPI desync</h1>
           <p class="muted">Live control of the zapret DPI desync on the OpenWrt router.</p></div>
         </section>
         <section class="grid">
           <article class="card" style="border-color:var(--warning)">
             <div class="card-header"><h3>Router unreachable</h3><span class="tag tag-warning">offline</span></div>
             <p>The panel could not reach the router over SSH, so the live state is unknown.</p>
             <p class="muted" style="font-size:12px">${escapeHtml(status.error || "no response")}</p>
             <p class="muted" style="font-size:12px">The panel stays usable; the desync keeps its last state on the router.</p>
             <form method="get" action="/admin/router/desync"><button class="btn" type="submit">Retry</button></form>
           </article>
         </section>`,
      ),
    );
  }

  const plan = status.plan;
  const running = status.serviceRunning === true;
  const scope = status.scope;
  const scopeRows = scope?.services.map(serviceRow).join("\n") || "";
  const edgeRow = scope
    ? `<tr>
        <td>${escapeHtml(scope.edge.label)}<div class="muted" style="font-size:12px">fleet edges</div></td>
        <td>${scope.edge.sources.map((source) => `<span class="tag tag-info">${escapeHtml(source)}</span>`).join(" ")}</td>
        <td style="font-size:12px">—</td>
        <td style="font-size:12px">${escapeHtml(String(scope.edge.addresses.length))} addresses<div>${addressList(scope.edge.addresses)}</div></td>
      </tr>`
    : "";

  const telegramRow = status.telegramIpsetMembers.length
    ? `<tr>
        <td>Telegram DC ranges<div class="muted" style="font-size:12px">router ipset telegram_v4</div></td>
        <td><span class="tag tag-info">${escapeHtml(SCOPE_SOURCE_TELEGRAM)}</span></td>
        <td style="font-size:12px">—</td>
        <td style="font-size:12px">${escapeHtml(String(status.telegramIpsetMembers.length))} ranges<div>${addressList(status.telegramIpsetMembers)}</div></td>
      </tr>`
    : "";

  const changeText = status.change
    ? `${status.change.added} added, ${status.change.removed} removed since the last refresh`
    : "no comparison yet";

  const scopeAge = status.files.reduce((oldest, file) => {
    if (file.ageSeconds === null) return oldest;
    return oldest === null ? file.ageSeconds : Math.max(oldest, file.ageSeconds);
  }, null as number | null);
  const stale = scopeAge !== null && scopeAge > 43_200;
  const scopeAgeText = scopeAge === null ? "unknown" : formatAge(scopeAge);

  const job = status.job;
  const jobRow = job
    ? `<tr><td>refresh job</td><td>${
        job.running
          ? `<span class="tag tag-warning">running</span> started ${escapeHtml(job.startedAt || "")}`
          : `<span class="tag ${job.ok ? "tag-success" : "tag-warning"}">${job.ok ? "finished" : "failed"}</span> ${escapeHtml(job.message || "")}`
      }</td></tr>`
    : "";

  const fileRows = status.files.map(fileRow).join("\n");
  const scopeConfig = status.scopeConfig;
  const scopeDomains = scopeConfig?.domains ?? [];
  const scopeText = scopeDomains.join("\n");
  const planText = plan
    ? plan.mode === "hook"
      ? `kernel set filled by <code>${escapeHtml(plan.hookFile || "")}</code>`
      : plan.mode === "userspace-ipset"
        ? `nfqws address list <code>${escapeHtml(plan.listFile)}</code>`
        : plan.mode === "userspace-hostlist"
          ? `nfqws domain list <code>${escapeHtml(plan.listFile)}</code>`
          : "unknown"
    : "unknown";

  return page(
    "Router DPI desync",
    adminLayout(
      "/admin/router/desync",
      `<section class="hero">
         <div><a href="/admin">← Administration</a><h1>Router DPI desync</h1>
         <p class="muted">Live control of the zapret DPI desync on the OpenWrt router (10.77.0.10).</p></div>
       </section>
       ${message ? `<div class="card" style="border-color:var(--success);color:var(--success)">${escapeHtml(message)}</div>` : ""}
       <section class="grid">
         <article class="card">
           <div class="card-header"><h3>Live state</h3>
             <span class="tag ${running ? "tag-success" : "tag-warning"}">${running ? "desync running" : "desync stopped"}</span></div>
           <table style="width:100%;border-collapse:collapse;font-size:13px">
             <tbody>
               <tr><td>zapret service</td><td>${escapeHtml(status.serviceState)}</td></tr>
               <tr><td>nfqws pid</td><td>${escapeHtml(status.nfqwsPid || "—")}</td></tr>
               <tr><td>nft destination rule</td><td><code>${escapeHtml(status.nftDestinationRule || "not found")}</code></td></tr>
               <tr><td>scope set</td><td><code>${escapeHtml(status.set?.name || plan?.setName || "—")}</code> — ${escapeHtml(String(status.set?.count ?? 0))} addresses</td></tr>
               <tr><td>scope mode</td><td>${planText}</td></tr>
               <tr><td>list used by the running nfqws</td><td><code>${escapeHtml(status.runningListFile || "—")}</code></td></tr>
               <tr><td>change since last refresh</td><td>${escapeHtml(changeText)}</td></tr>
               <tr><td>scope age</td><td><span class="tag ${stale ? "tag-warning" : "tag-success"}">${escapeHtml(scopeAgeText)}</span></td></tr>
               <tr><td>checked at</td><td>${escapeHtml(status.checkedAt)}</td></tr>
               ${jobRow}
             </tbody>
           </table>
           <div style="display:flex;gap:10px;flex-wrap:wrap;margin-top:14px">
             <form method="post" action="/api/admin/router/desync/action">
               <input type="hidden" name="action" value="start">
               <button class="btn btn-primary" type="submit" ${running ? "disabled" : ""}>Enable desync</button>
             </form>
             <form method="post" action="/api/admin/router/desync/action">
               <input type="hidden" name="action" value="stop">
               <button class="btn btn-warning" type="submit" ${running ? "" : "disabled"}>Disable desync</button>
             </form>
             <form method="post" action="/api/admin/router/desync/action">
               <input type="hidden" name="action" value="reload">
               <button class="btn" type="submit">Restart zapret</button>
             </form>
             <form method="post" action="/api/admin/router/desync/action">
               <input type="hidden" name="action" value="refresh">
               <button class="btn" type="submit">Refresh address list now</button>
             </form>
           </div>
           <p class="muted" style="font-size:12px;margin-top:10px">Disabling the desync stops zapret on the router: the nfqueue rule goes away with it, so no traffic is queued without a listener. A refresh rebuilds the scope set and restarts zapret, so the desync drops out for a couple of seconds.</p>
         </article>
         <article class="card">
           <div class="card-header"><h3>Scope</h3>
             <span class="tag tag-info">${escapeHtml(String(scopeDomains.length))} domains</span></div>
           <p style="font-size:12px;color:var(--text-muted)">The desync is applied to these domains only. A domain belongs here when the network really blocks it — desyncing a domain that works without it only adds latency to it and to everything that shares its addresses.</p>
           <form method="post" action="/api/admin/router/desync/scope">
             <textarea name="domains" rows="8" style="width:100%;font-family:var(--font-mono);font-size:12px" placeholder="one domain per line">${escapeHtml(scopeText)}</textarea>
             <div style="display:flex;gap:10px;flex-wrap:wrap;margin-top:12px">
               <button class="btn btn-primary" type="submit">Save scope and refresh</button>
               <span class="muted" style="font-size:12px;align-self:center">${escapeHtml(scopeConfig ? `source: ${scopeConfig.source}, updated ${scopeConfig.updatedAt}` : "no scope recorded yet")}</span>
             </div>
           </form>
           <p class="muted" style="font-size:12px;margin-top:10px">Saving writes the list to the router and refreshes the resolved addresses in the background. A stopped desync stays stopped.</p>
         </article>
         <article class="card">
           <div class="card-header"><h3>Scope sources</h3>
             <span class="tag">${escapeHtml(String(status.files.length))} files</span></div>
           <p style="font-size:12px;color:var(--text-muted)">Where the scope comes from and how old it is. The resolved service addresses rotate (anycast), so a stale list silently loses coverage — refresh when the age grows.</p>
           <table style="width:100%;border-collapse:collapse;font-size:13px">
             <thead><tr><th align="left">file</th><th align="left">size</th><th align="left">updated</th></tr></thead>
             <tbody>
               ${fileRows || `<tr><td colspan="3" class="muted">No list file found in the router config.</td></tr>`}
             </tbody>
           </table>
         </article>
         <article class="card">
           <div class="card-header"><h3>Protected scope</h3>
             <span class="tag">${escapeHtml(String(scope?.services.length ?? 0))} services</span></div>
           <p style="font-size:12px;color:var(--text-muted)">What is protected right now: the addresses in scope, the source that produced them, and how old the list is.</p>
           <table style="width:100%;border-collapse:collapse;font-size:13px">
             <thead><tr><th align="left">service</th><th align="left">source</th><th align="left">domains</th><th align="left">addresses</th></tr></thead>
             <tbody>
               ${edgeRow}
               ${scopeRows}
               ${telegramRow}
               ${scope ? "" : `<tr><td colspan="4" class="muted">No scope recorded yet — run a refresh.</td></tr>`}
             </tbody>
           </table>
           <p class="muted" style="font-size:12px;margin-top:10px">The per-service addresses are resolved live on the router through a public resolver; the scope set itself holds the aggregated prefixes that cover them.</p>
         </article>
       </section>`,
    ),
  );
}
