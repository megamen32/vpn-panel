import { readFile } from "node:fs/promises";
import path from "node:path";
import { adminLayout, escapeHtml, page } from "./html.js";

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
export const SCOPE_SOURCE_TELEGRAM = "router ipset telegram_v4";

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
