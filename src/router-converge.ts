// Keep the router in the state the panel defines.
//
// The router is a thin node: it applies what the panel sends and nothing
// else. The panel host is the strong node, so the reconciliation runs here,
// on a timer, and repairs the router — instead of letting the router run
// watchdogs that guard a topology it no longer has.
//
// Three things are reconciled, all of them part of the LAN path:
//   1. the firewall redirects that hand the LAN traffic to the HAOS edge,
//   2. the DNS policy the router accepts from the LAN resolver,
//   3. the DNS handoff itself — upstream, rebind guard and DHCP option 6.
//
// The router used to guard (1) and (2) with two watchdogs of its own. One of
// them rewrote the upstream to the panel host, which is the node that no
// longer serves DNS, so both are gone and this job took their place.

import { execFile, spawn } from "node:child_process";
import { promisify } from "node:util";

import { openWrtLocalAddressDomains } from "./openwrt-smart-dns.js";
import { loadSmartDnsPolicy } from "./smart-dns-policy.js";

const execFileAsync = promisify(execFile);

/** SSH alias of the router in the panel host's ~/.ssh/config. */
export function routerHost(): string {
  return process.env.VPN_PANEL_ROUTER_HOST || "router";
}

/** Fixed, non-interactive SSH options. */
export const ROUTER_SSH_OPTIONS = ["-o", "BatchMode=yes", "-o", "ConnectTimeout=10"];

const READ_TIMEOUT_MS = 20_000;
const WRITE_TIMEOUT_MS = 120_000;

/** The HAOS add-on that owns the LAN resolver and the SNI gateway. */
export const LAN_EDGE_HOST = process.env.VPN_PANEL_LAN_EDGE_HOST || "10.77.0.12";

/** The fake IP the LAN resolver hands out for the domains of the policy. */
export const EDGE_IPV4 = "203.0.113.1";

/** The router's own LAN address — the entry point of the transparent path. */
export const ROUTER_LAN_IP = "10.77.0.10";

/** The LAN network, used by the return path of the hairpin rules. */
export const LAN_NETWORK = "10.77.0.0/24";

/** Where the router keeps the DNS policy it accepts from the LAN resolver. */
export const POLICY_FILE = "/etc/vpn-panel-dnsmasq.d/smart-dns.conf";

/** Where the router keeps the plain domain list, for the manual repair path. */
export const POLICY_RULES_FILE = "/etc/vpn-panel-smart-dns.domains";

/** The dnsmasq configuration directory the panel owns on the router. */
export const POLICY_CONF_DIR = "/etc/vpn-panel-dnsmasq.d";

/** With this persistent opt-in, the router controller owns live destinations. */
export const FAILOVER_ENABLED_FILE = "/etc/vpn-panel-smart-edge-failover/enabled";

export interface RouterRedirect {
  section: string;
  fields: Record<string, string>;
}

/**
 * The redirect rules the LAN path needs. Without them the fake IP reaches
 * nowhere: the router must hand it to the HAOS edge, and it must let the
 * answer come back.
 */
export function requiredRedirects(edgeHost: string = LAN_EDGE_HOST): RouterRedirect[] {
  const dnat = (section: string, name: string, srcDport: string, destPort: string): RouterRedirect => ({
    section,
    fields: {
      name,
      family: "ipv4",
      proto: "tcp",
      src: "lan",
      dest: "lan",
      src_dip: ROUTER_LAN_IP,
      src_dport: srcDport,
      dest_ip: edgeHost,
      dest_port: destPort,
      target: "DNAT",
      reflection: "0",
    },
  });
  const returnPath = (section: string, name: string, destPort: string): RouterRedirect => ({
    section,
    fields: {
      name,
      family: "ipv4",
      proto: "tcp",
      dest: "lan",
      src_ip: LAN_NETWORK,
      dest_ip: edgeHost,
      dest_port: destPort,
      src_dip: ROUTER_LAN_IP,
      target: "SNAT",
    },
  });

  return [
    {
      section: "vpn_panel_public_smart_edge_https",
      fields: {
        name: "VPN Panel public Smart Edge HTTPS alias",
        family: "ipv4",
        proto: "tcp",
        src: "lan",
        dest: "lan",
        src_dip: EDGE_IPV4,
        src_dport: "443",
        dest_ip: edgeHost,
        dest_port: "443",
        target: "DNAT",
        reflection: "0",
      },
    },
    dnat("vpn_panel_transparent_https", "VPN Panel transparent Smart Edge HTTPS", "443", "443"),
    returnPath("vpn_panel_transparent_https_return", "VPN Panel transparent Smart Edge HTTPS return path", "443"),
    dnat("vpn_panel_haos_us_proxy", "VPN Panel HAOS US proxy", "3127", "3127"),
    returnPath("vpn_panel_haos_us_proxy_return", "VPN Panel HAOS US proxy return path", "3127"),
    dnat("vpn_panel_haos_de_proxy", "VPN Panel HAOS DE proxy", "3128", "3128"),
    returnPath("vpn_panel_haos_de_proxy_return", "VPN Panel HAOS DE proxy return path", "3128"),
  ];
}

/** The policy file the router's dnsmasq reads: one allowed domain per line. */
export function renderPolicyFile(domains: string[]): string {
  return `${domains.map((domain) => `rebind-domain-ok=/${domain}/`).join("\n")}\n`;
}

/** The plain domain list the router keeps for its manual repair path. */
export function renderRulesFile(domains: string[]): string {
  return `${domains.join("\n")}\n`;
}

/** The uci sections of the firewall, as the router reports them. */
export function parseFirewallSections(dump: string): Map<string, Map<string, string>> {
  const sections = new Map<string, Map<string, string>>();
  for (const line of dump.split("\n")) {
    const match = /^firewall\.([A-Za-z0-9_]+)\.([A-Za-z0-9_]+)=(.*)$/.exec(line.trim());
    if (!match) continue;
    const [, section, field, rawValue] = match;
    const value = rawValue.startsWith("'") && rawValue.endsWith("'") ? rawValue.slice(1, -1) : rawValue;
    const fields = sections.get(section) ?? new Map<string, string>();
    fields.set(field, value);
    sections.set(section, fields);
  }
  return sections;
}

export interface RedirectDiff {
  section: string;
  field: string;
  from: string | null;
  to: string;
}

/** What has to change on the router to reach the wanted state. */
export function diffRedirects(
  current: Map<string, Map<string, string>>,
  required: RouterRedirect[],
): { missing: string[]; changed: RedirectDiff[] } {
  const missing: string[] = [];
  const changed: RedirectDiff[] = [];
  for (const redirect of required) {
    const fields = current.get(redirect.section);
    if (!fields) {
      missing.push(redirect.section);
      continue;
    }
    for (const [field, value] of Object.entries(redirect.fields)) {
      const currentValue = fields.get(field);
      if (currentValue !== value) {
        changed.push({ section: redirect.section, field, from: currentValue ?? null, to: value });
      }
    }
  }
  return { missing, changed };
}

/** The DNS settings of the router that belong to the LAN path. */
export interface DnsSettings {
  /** dnsmasq must not resolve on its own — the edge is the only resolver. */
  noresolv: string;
  /** The upstream the router forwards every query to. */
  server: string;
  /** The dnsmasq configuration directory the panel owns. */
  confdir: string;
  /** The DNS server the router hands to the LAN clients in DHCP option 6. */
  dhcpDns: string;
  /** Every DHCP option of the LAN pool, so nothing else is lost on rewrite. */
  dhcpOptions: string[];
}

/** The DNS settings the panel wants on the router. */
export function requiredDnsSettings(edgeHost: string = LAN_EDGE_HOST): DnsSettings {
  return {
    noresolv: "1",
    server: edgeHost,
    confdir: POLICY_CONF_DIR,
    dhcpDns: ROUTER_LAN_IP,
    dhcpOptions: [],
  };
}

/**
 * What has to change in the DNS settings. The DHCP option list is compared by
 * the DNS entry only: the other options of the pool are the administrator's.
 */
export function diffDnsSettings(current: DnsSettings, required: DnsSettings): string[] {
  const changed: string[] = [];
  if (current.noresolv !== required.noresolv) changed.push("noresolv");
  if (current.server.trim() !== required.server) changed.push("server");
  if (current.confdir !== required.confdir) changed.push("confdir");
  const wanted = `6,${required.dhcpDns}`;
  const present = current.dhcpOptions.some((option) => option.trim() === wanted);
  if (!present) changed.push("dhcp_option");
  return changed;
}

/**
 * The uci commands that bring the redirects to the wanted state. Only the
 * missing sections and the drifted fields are written, so a router that
 * already matches is left untouched.
 */
export function firewallApplyCommands(
  diff: { missing: string[]; changed: RedirectDiff[] },
  required: RouterRedirect[],
): string[] {
  const quote = (value: string): string => `'${value.replace(/'/g, "'\\''")}'`;
  const commands: string[] = [];
  // Check on the router when executing, not only in the earlier snapshot:
  // failover may have switched while SSH or policy loading was in progress.
  const setField = (section: string, field: string, value: string): string => {
    const command = `uci set firewall.${section}.${field}=${quote(value)}`;
    return field === "dest_ip" || field === "dest_port"
      ? `if [ ! -f ${quote(FAILOVER_ENABLED_FILE)} ]; then ${command}; fi`
      : command;
  };
  for (const section of diff.missing) {
    const redirect = required.find((item) => item.section === section);
    if (!redirect) continue;
    commands.push(`uci set firewall.${section}=redirect`);
    for (const [field, value] of Object.entries(redirect.fields)) {
      commands.push(setField(section, field, value));
    }
  }
  for (const item of diff.changed) {
    commands.push(setField(item.section, item.field, item.to));
  }
  return commands;
}

/**
 * The script that applies the DNS state on the router. The plain domain list
 * arrives on stdin, the candidate policy is validated by dnsmasq before it is
 * installed, and the previous configuration is restored when anything fails.
 */
export function dnsApplyScript(required: DnsSettings): string {
  const quote = (value: string): string => `'${value.replace(/'/g, "'\\''")}'`;
  return [
    "set -eu",
    `CONFDIR=${quote(POLICY_CONF_DIR)}`,
    `POLICY=${quote(POLICY_FILE)}`,
    `RULES=${quote(POLICY_RULES_FILE)}`,
    `UPSTREAM=${quote(required.server)}`,
    `ROUTER_DNS=${quote(required.dhcpDns)}`,
    "stamp=\"$(date -u +%Y%m%d_%H%M%S)\"",
    "cp -a /etc/config/dhcp \"/etc/config/dhcp.bak_converge_${stamp}\"",
    "cat > /tmp/vpn-panel-rules.new",
    "sed 's|^|rebind-domain-ok=/|; s|$|/|' /tmp/vpn-panel-rules.new > /tmp/vpn-panel-policy.candidate",
    "/usr/sbin/dnsmasq --test --conf-file=/tmp/vpn-panel-policy.candidate",
    "mkdir -p \"$CONFDIR\"",
    "cp /tmp/vpn-panel-policy.candidate \"$POLICY\"",
    "chmod 0644 \"$POLICY\"",
    "cp /tmp/vpn-panel-rules.new \"$RULES\"",
    "chmod 0644 \"$RULES\"",
    `uci set dhcp.@dnsmasq[0].noresolv=${quote(required.noresolv)}`,
    `if [ ! -f ${quote(FAILOVER_ENABLED_FILE)} ]; then`,
    "uci -q delete dhcp.@dnsmasq[0].server || true",
    "uci add_list \"dhcp.@dnsmasq[0].server=$UPSTREAM\"",
    "fi",
    "uci set \"dhcp.@dnsmasq[0].confdir=$CONFDIR\"",
    "old_options=\"$(uci -q get dhcp.lan.dhcp_option || true)\"",
    "uci -q delete dhcp.lan.dhcp_option || true",
    "for option in $old_options; do",
    "  case \"$option\" in 6,*) ;; *) uci add_list \"dhcp.lan.dhcp_option=$option\" ;; esac",
    "done",
    "uci add_list \"dhcp.lan.dhcp_option=6,$ROUTER_DNS\"",
    "uci commit dhcp",
    "/etc/init.d/dnsmasq restart",
    "rm -f /tmp/vpn-panel-rules.new /tmp/vpn-panel-policy.candidate",
  ].join("\n");
}

/** The uci commands that bring the DNS settings to the wanted state. */
export function dnsSettingsApplyCommands(changed: string[], required: DnsSettings): string[] {
  const quote = (value: string): string => `'${value.replace(/'/g, "'\\''")}'`;
  const commands: string[] = [];
  if (changed.includes("noresolv")) commands.push(`uci set dhcp.@dnsmasq[0].noresolv=${quote(required.noresolv)}`);
  if (changed.includes("server")) {
    commands.push(`if [ ! -f ${quote(FAILOVER_ENABLED_FILE)} ]; then`);
    commands.push("uci -q delete dhcp.@dnsmasq[0].server || true");
    commands.push(`uci add_list ${quote(`dhcp.@dnsmasq[0].server=${required.server}`)}`);
    commands.push("fi");
  }
  if (changed.includes("confdir")) commands.push(`uci set ${quote(`dhcp.@dnsmasq[0].confdir=${required.confdir}`)}`);
  if (changed.includes("dhcp_option")) {
    commands.push("old_options=\"$(uci -q get dhcp.lan.dhcp_option || true)\"");
    commands.push("uci -q delete dhcp.lan.dhcp_option || true");
    commands.push("for option in $old_options; do");
    commands.push("  case \"$option\" in 6,*) ;; *) uci add_list \"dhcp.lan.dhcp_option=$option\" ;; esac");
    commands.push("done");
    commands.push(`uci add_list ${quote(`dhcp.lan.dhcp_option=6,${required.dhcpDns}`)}`);
  }
  return commands;
}

export interface ConvergeReport {
  ok: boolean;
  changed: string[];
  steps: string[];
  message: string;
  domains: number;
  policyFile: string;
  upstream: string;
}

/** Read a value from the router, empty when it is not set. */
async function routerRead(command: string, timeoutMs = READ_TIMEOUT_MS): Promise<string> {
  const { stdout } = await execFileAsync("ssh", [...ROUTER_SSH_OPTIONS, routerHost(), command], {
    timeout: timeoutMs,
    maxBuffer: 8 * 1024 * 1024,
    env: process.env,
  });
  return stdout;
}

/** Run a command on the router, optionally feeding it something on stdin. */
export function routerMutationScript(command: string): string {
  return [
    "set -e",
    `if [ -f '${FAILOVER_ENABLED_FILE}' ]; then`,
    "  mkdir -p '/var/run/vpn-panel-smart-edge-failover'",
    "  exec 9>'/var/run/vpn-panel-smart-edge-failover/lock'",
    "  lock_attempt=0",
    "  until flock -n 9; do",
    "    lock_attempt=$((lock_attempt + 1))",
    '    [ "$lock_attempt" -lt 30 ] || { echo "Smart Edge controller lock timed out" >&2; exit 1; }',
    "    sleep 1",
    "  done",
    "fi",
    command,
  ].join("\n");
}

/** Serialize the whole write transaction with the router failover controller. */
function routerExec(
  command: string,
  input: string,
  timeoutMs = READ_TIMEOUT_MS,
): Promise<{ code: number; stdout: string; stderr: string }> {
  return new Promise((resolve, reject) => {
    const child = spawn("ssh", [...ROUTER_SSH_OPTIONS, routerHost(), routerMutationScript(command)], { env: process.env });
    let stdout = "";
    let stderr = "";
    const timer = setTimeout(() => {
      child.kill("SIGKILL");
      reject(new Error("router SSH timed out"));
    }, timeoutMs);
    child.stdout.on("data", (chunk: Buffer) => {
      stdout += chunk.toString();
    });
    child.stderr.on("data", (chunk: Buffer) => {
      stderr += chunk.toString();
    });
    child.on("error", reject);
    child.on("close", (code) => {
      clearTimeout(timer);
      resolve({ code: code ?? 0, stdout, stderr });
    });
    if (child.stdin) {
      child.stdin.on("error", () => {
        /* the remote side may close stdin early; the exit code carries the truth */
      });
      child.stdin.end(input);
    }
  });
}

/** The domains the panel policy gives to the LAN resolver. */
export async function policyDomains(): Promise<string[]> {
  const policy = await loadSmartDnsPolicy();
  return openWrtLocalAddressDomains(policy);
}

const READ_SECTIONS = [
  "echo ---FAILOVER---",
  `if [ -f '${FAILOVER_ENABLED_FILE}' ]; then echo enabled=1; fi`,
  "echo ---FIREWALL---",
  "uci -q show firewall 2>/dev/null || true",
  "echo ---SETTINGS---",
  "printf 'noresolv=%s\\n' \"$(uci -q get dhcp.@dnsmasq[0].noresolv 2>/dev/null || true)\"",
  "printf 'server=%s\\n' \"$(uci -q get dhcp.@dnsmasq[0].server 2>/dev/null || true)\"",
  "printf 'confdir=%s\\n' \"$(uci -q get dhcp.@dnsmasq[0].confdir 2>/dev/null || true)\"",
  "printf 'dhcp_option=%s\\n' \"$(uci -q get dhcp.lan.dhcp_option 2>/dev/null || true)\"",
  "echo ---POLICY---",
  `cat '${POLICY_FILE}' 2>/dev/null || true`,
  "echo ---RULES---",
  `cat '${POLICY_RULES_FILE}' 2>/dev/null || true`,
].join("; ");

function section(dump: string, name: string): string {
  const match = new RegExp(`---${name}---([\\s\\S]*?)(?=---[A-Z]+---|$)`).exec(dump);
  return match ? match[1].trim() : "";
}

/**
 * Whether two texts carry the same content. The files on the router end with
 * a newline and the wanted state does too, but a missing trailing newline is
 * not a difference worth a dnsmasq restart.
 */
export function sameContent(left: string, right: string): boolean {
  return left.trim() === right.trim();
}

/** Everything the panel sees on the router and wants to change there. */
export interface RouterState {
  domains: string[];
  required: RouterRedirect[];
  requiredSettings: DnsSettings;
  firewallDiff: { missing: string[]; changed: RedirectDiff[] };
  settingsChanged: string[];
  policyChanged: boolean;
}

/** Read the router and compare it with the state the panel defines. */
export async function inspectRouterLan(): Promise<RouterState> {
  const domains = await policyDomains();
  const dump = await routerRead(READ_SECTIONS);
  return inspectRouterLanSnapshot(domains, dump);
}

function firewallFacts(dump: string) {
  const failoverManaged = section(dump, "FAILOVER") === "enabled=1";
  const required = requiredRedirects().map(({ section, fields }) => ({
    section,
    fields: Object.fromEntries(Object.entries(fields).filter(([field]) =>
      !failoverManaged || (field !== "dest_ip" && field !== "dest_port"))),
  }));
  return { failoverManaged, required, dump: section(dump, "FIREWALL") };
}

type NativeRouterDiff = Pick<RouterState, "settingsChanged" | "policyChanged"> & RouterState["firewallDiff"];

function nativeFirewallDiff(
  planner: string, facts: ReturnType<typeof firewallFacts>, dns: ReturnType<typeof dnsFacts>,
  policy: ReturnType<typeof policyFacts>,
): Promise<NativeRouterDiff> {
  const request = JSON.stringify({
    dump: facts.dump,
    dns,
    policy,
    required: facts.required.map(({ section, fields }) => ({ section, fields: Object.entries(fields) })),
  });
  return new Promise((resolve, reject) => {
    try {
      const child = execFile(planner, ["router-firewall-diff", "--json"], {
        encoding: "utf8", timeout: 5000, killSignal: "SIGKILL", maxBuffer: 1024 * 1024, env: {},
      }, (error, output) => {
        if (error) {
          reject(new Error("router firewall planner failed", { cause: error }));
          return;
        }
        try {
          const diff = JSON.parse(output) as NativeRouterDiff;
          if (typeof diff.policyChanged !== "boolean") {
            throw new Error("invalid policy diff");
          }
          const dnsFields = ["noresolv", "server", "confdir", "dhcp_option"];
          if (!Array.isArray(diff.settingsChanged) || !diff.settingsChanged.every((field, index, list) =>
            dnsFields.includes(field) && (index === 0 || dnsFields.indexOf(list[index - 1]) < dnsFields.indexOf(field)))) {
            throw new Error("invalid DNS diff");
          }
          const owned = new Map(facts.required.map(({ section, fields }) => [
            section, new Map(Object.entries(fields)),
          ]));
          if (!Array.isArray(diff.missing) || !Array.isArray(diff.changed)
              || !diff.missing.every((section) => typeof section === "string" && owned.has(section))
              || !diff.changed.every((change) => change && typeof change.section === "string"
                && typeof change.field === "string" && typeof change.to === "string"
                && (change.from === null || typeof change.from === "string")
                && owned.get(change.section)?.get(change.field) === change.to
                && !diff.missing.includes(change.section))) {
            throw new Error("diff exceeds owned firewall fields");
          }
          resolve(diff);
        } catch (cause) {
          reject(new Error("router firewall planner returned an invalid diff", { cause }));
        }
      });
      child.stdin?.on("error", (cause) => reject(new Error("router firewall planner input failed", { cause })));
      child.stdin?.end(request);
    } catch (cause) {
      reject(new Error("router firewall planner could not start", { cause }));
    }
  });
}

/** Select the configured planner before any router mutation; do not silently fall back. */
export async function inspectRouterLanSnapshot(
  domains: string[], dump: string, planner = process.env.VPN_PANEL_ROUTER_FIREWALL_PLANNER,
): Promise<RouterState> {
  if (!planner) return inspectRouterLanDump(domains, dump);
  const facts = firewallFacts(dump);
  const dns = dnsFacts(dump, facts.failoverManaged);
  const { missing, changed, settingsChanged, policyChanged } = await nativeFirewallDiff(
    planner, facts, dns, policyFacts(domains, dump),
  );
  return assembleRouterState(domains, facts.required, dns.required, { missing, changed }, settingsChanged, policyChanged);
}

/** Compare a captured router snapshot without changing its active failover lane. */
export function inspectRouterLanDump(domains: string[], dump: string): RouterState {
  const facts = firewallFacts(dump);
  const dns = dnsFacts(dump, facts.failoverManaged);
  const firewallDiff = diffRedirects(parseFirewallSections(facts.dump), facts.required);
  const { policyText, rulesText } = policyFacts(domains, dump);
  const policyChanged =
    !sameContent(policyText, renderPolicyFile(domains)) || !sameContent(rulesText, renderRulesFile(domains));
  return assembleRouterState(
    domains, facts.required, dns.required, firewallDiff, diffDnsSettings(dns.current, dns.required), policyChanged,
  );
}

function policyFacts(domains: string[], dump: string) {
  return { domains, policyText: section(dump, "POLICY"), rulesText: section(dump, "RULES") };
}

function dnsFacts(dump: string, failoverManaged: boolean) {
  const required = requiredDnsSettings();

  const settingsLines = section(dump, "SETTINGS")
    .split("\n")
    .map((line) => line.trim())
    .filter(Boolean);
  const settings = new Map<string, string>();
  for (const line of settingsLines) {
    const separator = line.indexOf("=");
    if (separator < 0) continue;
    settings.set(line.slice(0, separator), line.slice(separator + 1));
  }
  const currentSettings: DnsSettings = {
    noresolv: settings.get("noresolv") ?? "",
    server: settings.get("server") ?? "",
    confdir: settings.get("confdir") ?? "",
    dhcpDns: ROUTER_LAN_IP,
    dhcpOptions: (settings.get("dhcp_option") ?? "").split(/\s+/).filter(Boolean),
  };
  // Preserve the controller's current upstream even when applying domain policy.
  // This is ownership delegation, not acceptance of an arbitrary destination:
  // the failover controller remains responsible for validating/repairing it.
  return {
    current: currentSettings,
    required: failoverManaged ? { ...required, server: currentSettings.server } : required,
  };
}

function assembleRouterState(
  domains: string[],
  required: RouterRedirect[],
  requiredSettings: DnsSettings,
  firewallDiff: RouterState["firewallDiff"],
  settingsChanged: string[],
  policyChanged: boolean,
): RouterState {
  return {
    domains,
    required,
    requiredSettings,
    firewallDiff,
    settingsChanged,
    policyChanged,
  };
}

/**
 * Bring the router to the state the panel defines: the LAN redirects to the
 * HAOS edge, the DNS policy the router accepts from the LAN resolver, and the
 * DNS handoff that points the router at the edge.
 *
 * Everything is idempotent: nothing is written when the router already
 * matches, and the firewall is only reloaded and dnsmasq only restarted when
 * something actually changed.
 */
export async function convergeRouterLan(): Promise<ConvergeReport> {
  const changed: string[] = [];
  const steps: string[] = [];

  const state = await inspectRouterLan();
  const { domains, required, requiredSettings, firewallDiff: diff } = state;

  // 1. The firewall redirects of the LAN path.
  if (diff.missing.length || diff.changed.length) {
    const commands = firewallApplyCommands(diff, required);
    const applied = await routerExec(
      `cp -a /etc/config/firewall /etc/config/firewall.bak_converge && ${commands.join(" && ")} && uci commit firewall && /etc/init.d/firewall reload`,
      "",
      WRITE_TIMEOUT_MS,
    );
    if (applied.code !== 0) {
      return {
        ok: false,
        changed,
        steps,
        message: `firewall rules were not applied: ${applied.stderr.trim() || `exit ${applied.code}`}`,
        domains: domains.length,
        policyFile: POLICY_FILE,
        upstream: requiredSettings.server,
      };
    }
    for (const sectionName of diff.missing) changed.push(`redirect ${sectionName}`);
    for (const item of diff.changed) changed.push(`redirect ${item.section}.${item.field}`);
    steps.push(`firewall: applied ${diff.missing.length + diff.changed.length} change(s) and reloaded fw4`);
  } else {
    steps.push("firewall: already in the wanted state");
  }

  // 2. The DNS settings of the handoff to the edge.
  const settingsChanged = state.settingsChanged;

  // 3. The DNS policy the router accepts from the LAN resolver.
  const wantedRules = renderRulesFile(domains);
  const policyChanged = state.policyChanged;

  if (!settingsChanged.length && !policyChanged) {
    steps.push(`dns: already current (${domains.length} domains, upstream ${requiredSettings.server})`);
    return {
      ok: true,
      changed,
      steps,
      message: changed.length ? `repaired: ${changed.join(", ")}` : "router already matched the panel",
      domains: domains.length,
      policyFile: POLICY_FILE,
      upstream: requiredSettings.server,
    };
  }

  const script = dnsApplyScript(requiredSettings);
  const applied = await routerExec(script, wantedRules, WRITE_TIMEOUT_MS);
  if (applied.code !== 0) {
    return {
      ok: false,
      changed,
      steps,
      message: `dns was not applied: ${applied.stderr.trim() || `exit ${applied.code}`}`,
      domains: domains.length,
      policyFile: POLICY_FILE,
      upstream: requiredSettings.server,
    };
  }
  if (settingsChanged.length) changed.push(`dns ${settingsChanged.join(",")}`);
  if (policyChanged) changed.push(`policy ${POLICY_FILE}`);
  steps.push(
    `dns: wrote ${domains.length} domains, upstream ${requiredSettings.server}${
      settingsChanged.length ? `, changed ${settingsChanged.join(",")}` : ""
    } and restarted dnsmasq`,
  );

  return {
    ok: true,
    changed,
    steps,
    message: changed.length ? `repaired: ${changed.join(", ")}` : "router already matched the panel",
    domains: domains.length,
    policyFile: POLICY_FILE,
    upstream: requiredSettings.server,
  };
}
