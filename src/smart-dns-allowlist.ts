// smart-dns-allowlist.ts — manage the SmartDNS edge-allow-list (the in-memory
// store consulted by smartedge-go via /edge-auth). Used for plain DNS-over-UDP
// clients (routers that can't speak DoH/DoT) — those authenticate by source
// IP only, so the IP must be on the allow-list before DPI starts trusting it.
//
// Wired by /admin/smart-dns/allowlist (page) and /api/admin/smart-dns/allowlist
// (form handlers) on the VPN panel (server-100).
//
// Gateway contract (scripts/smartdns-go/main.go, /edge-allowlist):
//   - POST body: { ip, clientId, domain, port, ttlMs, source, permanent? }
//   - `permanent` is an explicit override; when it is absent the gateway
//     derives it from the source: a source starting with "panel" ⇒ permanent,
//     anything else is a plain TTL entry (until = now + ttlMs).
//   - a permanent entry carries no TTL: the gateway drops it once no traffic
//     has been seen from that IP for the inactivity window (default 30d). The
//     projected removal date is lastSeen + inactivityMs and it slides forward
//     while the client keeps using the DNS path.
//
// So no record here is permanent in the "forever" sense: every manual record
// is temporary and the table shows the absolute moment the gateway removes it.

import { page as renderPage } from "./html.js";
import { escapeHtml } from "./html.js";

export type AllowedEntry = {
  ip: string;
  until: number;
  source: string;
  // New fields (smartdns-go ≥ post-permanent patch). Older builds returned
  // only ip/until/source — render defensively.
  permanent?: boolean;
  lastSeen?: number; // unix ms of last successful /edge-auth hit
  idleMs?: number; // ms since lastSeen (only present for permanent)
  expiresAt?: number; // lastSeen + inactivityMs (only present for permanent)
  inactivityMs?: number; // configured inactivity window for this entry
  domain?: string; // the hostname the client resolved (gateway ≥ allowlist-domains patch)
};

export type AllowlistResponse = {
  ok: boolean;
  now: number;
  ttlMs: number;
  allowed: AllowedEntry[];
};

// -----------------------------------------------------------------------
// SmartDNS HTTP client
// -----------------------------------------------------------------------

export function smartDnsBaseUrl(): string {
  // The panel and the SmartDNS gateway share the host: the gateway serves
  // the allow-list API on its loopback DoH listener. The retired server-44
  // host made every allow-list action fail with a fetch error.
  return (process.env.SMART_DNS_URL || "http://127.0.0.1:8053").replace(/\/$/, "");
}

export function smartDnsToken(): string {
  return process.env.SMART_DNS_TOKEN || "";
}

export class SmartDnsClient {
  constructor(private readonly baseUrl: string = smartDnsBaseUrl(), private readonly token: string = smartDnsToken()) {}

  get isConfigured(): boolean {
    return this.token.length > 0;
  }

  private async req<T>(path: string, init: RequestInit = {}): Promise<T> {
    if (!this.token) {
      throw new SmartDnsError(0, "SMART_DNS_TOKEN env var is empty on the panel");
    }
    const headers = new Headers(init.headers);
    headers.set("X-Edge-Auth-Token", this.token);
    const r = await fetch(`${this.baseUrl}${path}`, { ...init, headers, signal: AbortSignal.timeout(8000) });
    if (!r.ok) throw new SmartDnsError(r.status, `smartdns ${path} ${r.status}: ${await r.text().catch(() => "")}`);
    return r.json() as Promise<T>;
  }

  async listAllow(): Promise<AllowlistResponse> {
    const out = await this.req<AllowlistResponse>("/edge-allowlist", { method: "GET" });
    return { ...out, allowed: (out.allowed ?? []) };
  }

  async addAllow(input: {
    ip: string;
    clientId?: string;
    ttlMs?: number;
    domain?: string;
    port?: number;
    source?: string;
    permanent?: boolean;
  }): Promise<{ ok: boolean; ip: string; until: number }> {
    return this.req("/edge-allowlist", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        ip: input.ip,
        clientId: input.clientId,
        ttlMs: input.ttlMs,
        domain: input.domain,
        port: input.port,
        source: input.source,
        permanent: input.permanent,
      }),
    });
  }

  async removeAllow(ip: string): Promise<{ ok: boolean; ip: string }> {
    return this.req(`/edge-allowlist?ip=${encodeURIComponent(ip)}`, { method: "DELETE" });
  }
}

export class SmartDnsError extends Error {
  constructor(public readonly status: number, message: string) {
    super(message);
    this.name = "SmartDnsError";
  }
}

// -----------------------------------------------------------------------
// Source IP detection (Mac's public IP behind nginx proxy → request.ip)
// -----------------------------------------------------------------------

/**
 * Best-effort source IP for the user, walking X-Forwarded-For first.
 * Used to seed the allow-list with the user's *public* IP automatically,
 * not the LAN/RFC1918 address the request came from.
 */
export function publicIpFromRequest(request: { ip: string; headers: Record<string, unknown> }): string {
  const xff = request.headers["x-forwarded-for"];
  if (typeof xff === "string" && xff.trim()) {
    return normalizeIp(xff.split(",")[0].trim());
  }
  const xri = request.headers["x-real-ip"];
  if (typeof xri === "string" && xri.trim()) {
    return normalizeIp(xri.trim());
  }
  return normalizeIp(request.ip);
}

function normalizeIp(s: string): string {
  let v = (s || "").trim();
  if (v.startsWith("::ffff:")) v = v.slice(7);
  if (v.includes(",")) v = v.split(",")[0].trim();
  if (v.startsWith("[") && v.endsWith("]")) v = v.slice(1, -1);
  return v;
}

// -----------------------------------------------------------------------
// IP scope — a loopback/private address is useless as a DNS client identity
// -----------------------------------------------------------------------

export type IpScope = "public" | "loopback" | "private" | "reserved" | "invalid";

/**
 * Classify an address the way the gateway sees it: SmartDNS matches a client
 * by the *public* source IP, so a loopback (admin sitting on the panel host),
 * an RFC1918 address or a reserved range can never be a working entry.
 */
export function classifyIp(raw: string): IpScope {
  const ip = normalizeIp(raw);
  if (!ip) return "invalid";
  if (ip.includes(":")) return classifyIpv6(ip);
  return classifyIpv4(ip);
}

function classifyIpv4(ip: string): IpScope {
  const parts = ip.split(".");
  if (parts.length !== 4) return "invalid";
  const nums = parts.map((p) => (/^\d{1,3}$/.test(p) ? Number(p) : Number.NaN));
  if (nums.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return "invalid";
  const [a, b, c] = nums;
  if (a === 127) return "loopback";
  if (a === 0) return "reserved";
  if (a === 10) return "private";
  if (a === 172 && b >= 16 && b <= 31) return "private";
  if (a === 192 && b === 168) return "private";
  if (a === 169 && b === 254) return "reserved"; // link-local
  if (a === 100 && b >= 64 && b <= 127) return "reserved"; // CGNAT
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return "reserved"; // IETF / TEST-NET-1
  if (a === 198 && (b === 18 || b === 19)) return "reserved"; // benchmarking
  if (a === 198 && b === 51 && c === 100) return "reserved"; // TEST-NET-2
  if (a === 203 && b === 0 && c === 113) return "reserved"; // TEST-NET-3
  if (a >= 224) return "reserved"; // multicast, reserved, broadcast
  return "public";
}

function classifyIpv6(ip: string): IpScope {
  const low = ip.toLowerCase();
  if (low === "::1" || low === "0:0:0:0:0:0:0:1") return "loopback";
  if (low === "::") return "reserved";
  const mapped = low.match(/^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/);
  if (mapped) return classifyIpv4(mapped[1]);
  if (/^f[cd]/.test(low)) return "private"; // unique-local fc00::/7
  if (/^fe[89ab]/.test(low)) return "reserved"; // link-local fe80::/10
  if (low.startsWith("ff")) return "reserved"; // multicast
  if (low.startsWith("2001:db8")) return "reserved"; // documentation
  return "public";
}

/** Human phrase for a scope, used in the "quick add is hidden" explanation. */
export function scopeLabel(scope: IpScope): string {
  switch (scope) {
    case "loopback":
      return "a loopback address";
    case "private":
      return "a private (RFC1918) address";
    case "reserved":
      return "a reserved address";
    case "invalid":
      return "not a valid IP address";
    default:
      return "a public address";
  }
}

/** Why the address cannot be used for a quick add. */
export function scopeReason(scope: IpScope): string {
  switch (scope) {
    case "loopback":
      return "The request came from the panel host itself, so this address can never identify a remote DNS client.";
    case "private":
      return "SmartDNS matches clients by their public source IP, so a LAN address is useless here.";
    case "reserved":
      return "SmartDNS matches clients by their public source IP, so a reserved or link-local address is useless here.";
    case "invalid":
      return "The request did not carry a usable IP address.";
    default:
      return "";
  }
}

// -----------------------------------------------------------------------
// Formatting helpers
// -----------------------------------------------------------------------

/** Render a millisecond duration as a short human string. */
export function formatDuration(ms: number): string {
  const abs = Math.max(0, Math.round(ms));
  const sec = Math.floor(abs / 1000);
  if (sec < 60) return `${sec}s`;
  const min = Math.floor(sec / 60);
  if (min < 60) return `${min} min`;
  const hr = Math.floor(min / 60);
  if (hr < 48) {
    const remMin = min - hr * 60;
    return remMin ? `${hr}h ${remMin}m` : `${hr}h`;
  }
  const days = Math.floor(hr / 24);
  const remHr = hr - days * 24;
  return remHr ? `${days}d ${remHr}h` : `${days}d`;
}

/** Render an absolute unix-ms timestamp as "YYYY-MM-DD HH:MM" in local TZ. */
export function formatLocalTime(ms: number): string {
  if (!ms || ms <= 0) return "—";
  const d = new Date(ms);
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

// -----------------------------------------------------------------------
// Gateway semantics as the page sees them
// -----------------------------------------------------------------------

/** Inactivity window the gateway applies when its config leaves it unset. */
export const DEFAULT_INACTIVITY_MS = 30 * 24 * 3600 * 1000;

/**
 * The fixed set of sources the panel offers. The gateway derives the entry
 * kind from the source: "panel*" sources become temporary manual entries
 * (auto-removed after the inactivity window), "auto" stays a plain TTL entry.
 */
export const ALLOWLIST_SOURCES = {
  manual: "panel:manual",
  auto: "auto",
  panel: "panel",
} as const;

/** The select options rendered in the "add any IP manually" form. */
export function sourceOptions(inactivityMs: number): { value: string; label: string }[] {
  const term = manualTerm(inactivityMs);
  return [
    { value: ALLOWLIST_SOURCES.manual, label: `Manual entry — ${term}` },
    { value: ALLOWLIST_SOURCES.auto, label: "Auto-seeded — plain TTL entry, no inactivity rule" },
    { value: ALLOWLIST_SOURCES.panel, label: `Panel entry — ${term}` },
  ];
}

/**
 * The inactivity window the gateway uses: the window it reports with the
 * entries, or the gateway default when it reports none.
 */
export function resolveInactivityMs(entries: AllowedEntry[]): number {
  for (const entry of entries) {
    if (typeof entry.inactivityMs === "number" && entry.inactivityMs !== 0) return entry.inactivityMs;
  }
  return DEFAULT_INACTIVITY_MS;
}

export type EntryKind = "manual" | "auto";

/**
 * What a row really is: a manual entry (temporary — the gateway removes it
 * after the inactivity window) or an auto-seeded entry (plain TTL, refreshed
 * by the gateway on every successful DNS query).
 */
export function entryKind(entry: AllowedEntry): EntryKind {
  if (entry.permanent === true) return "manual";
  const src = (entry.source || "").trim().toLowerCase();
  if (src.startsWith("panel") || src === "manual") return "manual";
  return "auto";
}

// -----------------------------------------------------------------------
// Page renderer
// -----------------------------------------------------------------------

export type AllowlistPageInput = {
  status: "ok" | "error" | null;
  message: string | null;
  detectedIp: string;
  entries: AllowedEntry[];
  ttlMs: number;
  serverNow: number;
  panelBaseUrl: string;
};

/** "Remove the DNS allow-list entry for <ip>?" — the address is named. */
function removeConfirmMessage(ip: string): string {
  return `Remove the access for ${ip}? The device loses access to DNS-over-UDP until the entry is back.`;
}

export function allowlistPage(input: AllowlistPageInput): string {
  const statusTag = input.status === "ok"
    ? `<p class="tag good">OK — ${escapeHtml(input.message || "saved")}</p>`
    : input.status === "error"
      ? `<p class="tag bad">ERROR — ${escapeHtml(input.message || "unknown")}</p>`
      : "";

  const inactivityMs = resolveInactivityMs(input.entries);
  const manualTermText = manualTerm(inactivityMs);

  // --- quick add ---------------------------------------------------------
  const detectedScope = classifyIp(input.detectedIp);
  const detectedIsPublic = detectedScope === "public";

  const detectedBlock = !input.detectedIp
    ? `<p class="tag bad">Could not detect the client IP from the request — check X-Forwarded-For in nginx.</p>`
    : detectedIsPublic
      ? `<p>Detected public IP: <code>${escapeHtml(input.detectedIp)}</code></p>
         <form method="post" action="/api/admin/smart-dns/allowlist/add" class="row">
           <input type="hidden" name="ip" value="${escapeHtml(input.detectedIp)}">
           <input type="hidden" name="ttlMs" value="86400000">
           <input type="hidden" name="source" value="${ALLOWLIST_SOURCES.auto}">
           <button class="btn" type="submit">Add my current IP (auto-seeded, 24h TTL)</button>
         </form>
         <form method="post" action="/api/admin/smart-dns/allowlist/add" class="row" style="margin-top:6px">
           <input type="hidden" name="ip" value="${escapeHtml(input.detectedIp)}">
           <input type="hidden" name="source" value="${ALLOWLIST_SOURCES.manual}">
           <button class="btn" type="submit">Add my current IP as a temporary manual entry</button>
           <span class="muted">${escapeHtml(manualTermText)}</span>
         </form>`
      : `<p class="tag bad">Detected IP <code>${escapeHtml(input.detectedIp)}</code> is ${escapeHtml(scopeLabel(detectedScope))} — quick add is hidden.</p>
         <p class="muted">${escapeHtml(scopeReason(detectedScope))} Add the public IP of the router manually below.</p>`;

  const detectedEntry = input.detectedIp ? input.entries.find((e) => e.ip === input.detectedIp) : undefined;
  const detectedNote = detectedIsPublic && detectedEntry
    ? `<p class="tag good">Your IP is already on the allow-list (${entryKind(detectedEntry) === "manual" ? "manual" : "auto-seeded"}).</p>`
    : "";

  // --- live entries ------------------------------------------------------
  const rows = input.entries.length === 0
    ? `<tr><td colspan="6" class="muted">No entries yet. SmartDNS will auto-seed the IP once you enable it on a user and that user opens chatgpt.com (or any proxy-routed domain).</td></tr>`
    : input.entries
        .map((entry) => {
          const kind = entryKind(entry);
          const isPermanent = entry.permanent === true;
          let typeCell: string;
          let dueCell: string;
          let rowClass = "";

          if (isPermanent) {
            // Temporary manual entry: no TTL, the gateway removes it once the
            // inactivity window has passed without traffic.
            const idle = entry.idleMs ?? 0;
            const win = typeof entry.inactivityMs === "number" && entry.inactivityMs !== 0 ? entry.inactivityMs : inactivityMs;
            const expiresAt = entry.expiresAt ?? (entry.lastSeen ? entry.lastSeen + win : 0);
            const left = win > 0 ? Math.max(0, expiresAt - input.serverNow) : Number.POSITIVE_INFINITY;
            typeCell = `<span class="tag good">manual</span> <span class="muted">temporary — ${escapeHtml(manualTerm(win))}</span>`;
            if (win <= 0) {
              dueCell = `<span class="muted">no inactivity limit — removed manually only</span>`;
            } else if (left <= 0) {
              dueCell = `<span class="tag bad">idle ${escapeHtml(formatDuration(idle))} — window passed</span> <span class="muted">· was due ${escapeHtml(formatLocalTime(expiresAt))}</span>`;
              rowClass = ' class="warn"';
            } else if (left < win / 4) {
              dueCell = `${escapeHtml(formatDuration(left))} left <span class="muted">· auto-remove ${escapeHtml(formatLocalTime(expiresAt))}</span>`;
              rowClass = ' class="warn"';
            } else {
              dueCell = `${escapeHtml(formatDuration(left))} left <span class="muted">· auto-remove ${escapeHtml(formatLocalTime(expiresAt))} (idle ${escapeHtml(formatDuration(idle))})</span>`;
            }
          } else {
            // Plain TTL entry: auto-seeded entries are re-stamped by the
            // gateway on every DNS query, manual ones keep their TTL.
            const until = entry.until ?? 0;
            const remaining = until - input.serverNow;
            typeCell = kind === "manual"
              ? `<span class="tag good">manual</span> <span class="muted">temporary — plain TTL entry</span>`
              : `<span class="tag">auto-seeded</span> <span class="muted">refreshed on every DNS query</span>`;
            if (until > 0 && remaining <= 0) {
              dueCell = `<span class="tag bad">expired — pending GC</span> <span class="muted">· was due ${escapeHtml(formatLocalTime(until))}</span>`;
              rowClass = ' class="warn"';
            } else {
              dueCell = `${escapeHtml(formatDuration(remaining))} left <span class="muted">· until ${escapeHtml(formatLocalTime(until))}</span>`;
            }
          }

          const seenCell = entry.lastSeen && entry.lastSeen > 0
            ? `${escapeHtml(formatLocalTime(entry.lastSeen))} <span class="muted">(${escapeHtml(formatDuration(input.serverNow - entry.lastSeen))} ago)</span>`
            : `<span class="muted">never</span>`;

          const sourceNote = sourceNoteFor(entry.source);
          const sourceCell = `<code>${escapeHtml(entry.source)}</code>${sourceNote ? ` <span class="muted">${escapeHtml(sourceNote)}</span>` : ""}`;

          const confirm = escapeHtml(JSON.stringify(removeConfirmMessage(entry.ip)));
          return `<tr${rowClass}>
            <td><code>${escapeHtml(entry.ip)}</code></td>
            <td>${typeCell}</td>
            <td>${dueCell}</td>
            <td>${seenCell}</td>
            <td>${sourceCell}</td>
            <td>
              <form method="post" action="/api/admin/smart-dns/allowlist/remove" style="display:inline" onsubmit="return confirm(${confirm})">
                <input type="hidden" name="ip" value="${escapeHtml(entry.ip)}">
                <button class="btn warn" type="submit" title="Remove ${escapeHtml(entry.ip)} from the DNS allow-list">Remove</button>
              </form>
            </td>
          </tr>`;
        })
        .join("\n");

  // --- add any IP manually ----------------------------------------------
  const sourceSelect = sourceOptions(inactivityMs)
    .map((opt) => `<option value="${escapeHtml(opt.value)}">${escapeHtml(opt.label)}</option>`)
    .join("\n            ");

  const ttlHours = Math.round(input.ttlMs / 3600000);

  return renderPage(
    "SmartDNS — IP allow-list (UDP)",
    `<section class="hero">
       <div><a href="/admin/smart-dns">← SmartDNS</a><h1>DNS-over-UDP allow-list</h1>
       <p class="muted">Plain DNS (UDP/5353) clients authenticate by source IP. Add the public IP of the
       router (or any DoT/DoH-less device) here so DPI trusts its tagged SNI traffic.
       <br>Auto-seeded entries (smart-edge auto-insert) live for the gateway TTL: ${ttlHours}h, and the timer restarts on every successful DNS query.
       <br>Manual entries are <b>temporary</b>: they are ${escapeHtml(manualTermText)}.
       The absolute removal date of every record is in the table below.</p></div>
     </section>
     <section class="grid">
       <article class="card">
         <h2>Quick add</h2>
         ${statusTag}
         ${detectedBlock}
         ${detectedNote}
         <h3 style="margin-top:18px">Add any IP manually</h3>
         <form method="post" action="/api/admin/smart-dns/allowlist/add" class="grid">
           <label class="third">IP address<input class="input" name="ip" placeholder="203.0.113.42" required pattern="^[0-9.]+$"></label>
           <label class="third">TTL (hours)<input class="input" name="ttlHours" value="24" pattern="^[0-9]+$"></label>
           <label class="third">Source<select class="input" name="source">
             ${sourceSelect}
           </select></label>
           <div class="wide"><button class="btn" type="submit">Add entry</button>
             <span class="muted">The TTL applies to auto-seeded entries; manual entries are ${escapeHtml(manualTermText)}.</span>
           </div>
         </form>
       </article>
       <article class="card">
         <h2>Live entries <span class="tag">${input.entries.length}</span></h2>
         <table style="width:100%; border-collapse:collapse">
           <thead>
             <tr><th align="left">IP</th><th align="left">type</th><th align="left">expiry</th><th align="left">last seen</th><th align="left">source</th><th></th></tr>
           </thead>
           <tbody>${rows}</tbody>
         </table>
         <p class="muted" style="margin-top:10px">Panel API base: <code>${escapeHtml(input.panelBaseUrl)}</code></p>
       </article>
     </section>`,
  );
}

/** Short explanation for the sources the panel offers; anything else is shown raw. */
function sourceNoteFor(source: string): string {
  const src = (source || "").trim().toLowerCase();
  if (src === ALLOWLIST_SOURCES.manual) return "manual entry";
  if (src === ALLOWLIST_SOURCES.auto) return "auto-seeded";
  if (src === ALLOWLIST_SOURCES.panel) return "panel entry";
  return "";
}

/** How long a temporary manual entry survives without traffic. */
function manualTerm(inactivityMs: number): string {
  if (inactivityMs > 0) return `auto-removed after ${formatDuration(inactivityMs)} without traffic`;
  return "kept until an admin removes it (no inactivity limit configured)";
}
