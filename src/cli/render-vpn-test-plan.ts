import { spawnSync } from "node:child_process";
import dns from "node:dns/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { loadAppConfig } from "../config.js";
import { loadSecureConfig, type SecureConfig, type SecureNode } from "../secure-config.js";

type JsonObject = Record<string, unknown>;

function regionForEndpoint(id: string): "DE" | "US" | "FI" | null {
  if (id.startsWith("de-") || id.includes("-de-")) return "DE";
  if (id.startsWith("us-") || id.includes("-us-")) return "US";
  if (id.startsWith("fi-") || id.includes("-fi-")) return "FI";
  return null;
}

function modeForEndpoint(id: string): "smart" | "full" | "diagnostic" {
  if (id.startsWith("smart-")) return "smart";
  if (id.startsWith("full-") || id === "fi-helsinki-relay") return "full";
  return "diagnostic";
}

function vpsHostForRegion(secure: SecureConfig, region: "DE" | "US" | "FI"): string | undefined {
  if (region === "FI") return undefined;
  const entry = secure.vps_list.find((vps) => region === "DE" ? /de|germany/i.test(vps.label) : /us|usa|america/i.test(vps.label));
  return entry?.host;
}

async function resolveHost(host: string | undefined): Promise<string | undefined> {
  if (!host) return undefined;
  try {
    const result = await dns.lookup(host, { family: 4 });
    return result.address;
  } catch {
    return undefined;
  }
}

async function endpointExpectation(secure: SecureConfig, node: SecureNode): Promise<JsonObject> {
  const region = regionForEndpoint(node.id);
  const relayConfig = { ...(secure.server_configs.ru || {}), ...(secure.server_configs["regional-relays"] || {}) };
  const socksAddress = relayConfig.us_tcp_socks_address;
  const geoAutoEnabled = secure.server_configs["regional-relays"]?.geo_auto_enabled === true;
  const regionalRelay = /^(?:(?:smart|full)-(?:de|us)-relay(?:-mobile)?|fi-helsinki-relay)$/.test(node.id);
  const usRelaySocksHost = /^(full|smart)-us-relay(-mobile)?$/.test(node.id) &&
    typeof socksAddress === "string" && socksAddress.trim() ? socksAddress.trim() : undefined;
  const proxy5UsAuto = secure.server_configs["regional-relays"]?.proxy5_us_auto_enabled === true;
  // Geo AUTO can move every regional relay between exits inside its region.
  // Exact address checks remain useful for direct VPS/HY2 endpoints below.
  if (geoAutoEnabled && regionalRelay) return { mode: modeForEndpoint(node.id), region };
  // Proxy5 rotates verified US IPs: a fixed historical exit IP would mark
  // healthy Smart US traffic as failed even when the gateway is US-only.
  const rotatingUs = proxy5UsAuto && /^(smart-us-relay)(-mobile)?$/.test(node.id);
  const exitIp = region && !rotatingUs ? await resolveHost(usRelaySocksHost || vpsHostForRegion(secure, region)) : undefined;
  return {
    mode: modeForEndpoint(node.id),
    ...(region ? { region, ...(exitIp ? { exitIp } : {}) } : {}),
  };
}

/**
 * Keep Helsinki available to the runner when it is absent from secure.json.
 * An enabled owner-configured node takes precedence over this fallback.
 */
const ownerManagedTestEndpoints = [{
  id: "fi-helsinki-relay",
  label: "🇫🇮 Helsinki, Finland",
  kind: "vless-reality",
  address: "192.0.2.17",
  port: 443,
  enabled: true,
  region: "FI",
}] as const;

/** Render the benchmark plan from the same enabled endpoint catalog as subscriptions. */
export async function renderVpnTestPlan(template: JsonObject, secure: SecureConfig): Promise<JsonObject> {
  const enabledNodes = secure.nodes.filter((node) => node.enabled);
  const enabledIds = new Set(enabledNodes.map((node) => node.id));
  const endpointCatalog = [...enabledNodes.map((node) => ({
    id: node.id,
    label: node.label ?? node.id,
    kind: node.kind,
    address: node.address,
    port: node.port,
    enabled: node.enabled,
    region: regionForEndpoint(node.id),
  })), ...ownerManagedTestEndpoints.filter((node) => !enabledIds.has(node.id))];
  const expectations: JsonObject = {};
  for (const node of enabledNodes) expectations[node.id] = await endpointExpectation(secure, node);
  expectations["fi-helsinki-relay"] = { mode: "full", region: "FI" };
  return {
    ...template,
    schemaVersion: 1,
    generatedFrom: "secure.json:nodes",
    endpointCatalog,
    endpointExpectations: expectations,
  };
}

const lookupAliases = ["germany", "us", "usRelayOverride"] as const;
type LookupAlias = typeof lookupAliases[number];

function prepareNativeBenchmark(secure: SecureConfig) {
  const relay = secure.server_configs["regional-relays"];
  const socksAddress = { ...secure.server_configs.ru, ...relay }.us_tcp_socks_address;
  const byAlias: Record<LookupAlias, string | undefined> = {
    germany: vpsHostForRegion(secure, "DE"),
    us: vpsHostForRegion(secure, "US"),
    usRelayOverride: typeof socksAddress === "string" ? socksAddress.trim() : undefined,
  };
  return {
    byAlias,
    fixture: {
      nodes: secure.nodes.filter(({ enabled }) => enabled).map(({ id, label, kind, address, port, enabled }) => ({
        id, label, kind, address, port, enabled,
      })),
      hosts: Object.fromEntries(lookupAliases.filter((alias) => byAlias[alias]).map((alias) => [alias, alias])),
      geoAuto: relay?.geo_auto_enabled === true,
      rotateProxy5Us: relay?.proxy5_us_auto_enabled === true,
    },
  };
}

function decodeLookups(value: unknown, length: number, byAlias: Record<LookupAlias, string | undefined>) {
  if (!Array.isArray(value) || value.length > length) throw new Error("Invalid benchmark lookup request list");
  const requests = value.map((item: unknown) => {
    if (!item || typeof item !== "object") throw new Error("Invalid benchmark lookup request");
    const { index, host } = item as { index?: unknown; host?: unknown };
    const alias = lookupAliases.find((known) => known === host);
    if (typeof index !== "number" || !Number.isSafeInteger(index) || index < 0 || index >= length
        || !alias || !byAlias[alias]) {
      throw new Error("Invalid benchmark lookup index or alias");
    }
    return { index, target: byAlias[alias] };
  });
  if (requests.some(({ index }, position) => position > 0 && index <= requests[position - 1].index)) {
    throw new Error("Benchmark lookup requests are not in endpoint order");
  }
  return requests;
}

function runNativeBenchmark(planner: string, args: string[]): string {
  const result = spawnSync(planner, ["benchmark-test-plan", ...args], {
    encoding: "utf8", shell: false, timeout: 15_000, maxBuffer: 1024 * 1024,
    env: process.platform === "win32" && process.env.SystemRoot ? { SystemRoot: process.env.SystemRoot } : {},
  });
  if (result.error || result.status !== 0) throw new Error("Selected native benchmark planner did not complete");
  return result.stdout;
}

async function nativeBenchmark(template: JsonObject, secure: SecureConfig, planner: string): Promise<JsonObject> {
  if (!path.isAbsolute(planner)) throw new Error("VPN_PANEL_BENCHMARK_PLANNER must be an absolute path");
  const { byAlias, fixture } = prepareNativeBenchmark(secure);
  const workspace = await mkdtemp(path.join(tmpdir(), "bez-benchmark-plan-"));
  try {
    const input = path.join(workspace, "input.json");
    const output = path.join(workspace, "output.json");
    const emptyTemplate = path.join(workspace, "template.json");
    await writeFile(emptyTemplate, "{}", { mode: 0o600 });
    await writeFile(input, JSON.stringify(fixture), { mode: 0o600 });
    const requested: unknown = JSON.parse(runNativeBenchmark(planner, ["--lookups", "--fixture", input]));
    const entries: Array<[number, string]> = [];
    for (const { index, target } of decodeLookups(requested, fixture.nodes.length, byAlias)) {
      const ip = await resolveHost(target);
      if (ip) entries.push([index, ip]);
    }
    await writeFile(input, JSON.stringify({ ...fixture, resolvedIpv4ByNode: Object.fromEntries(entries) }), { mode: 0o600 });
    runNativeBenchmark(planner, ["--fixture", input, output, emptyTemplate]);
    const plan = JSON.parse(await readFile(output, "utf8")) as JsonObject;
    if (plan.schemaVersion !== 1 || plan.generatedFrom !== "secure.json:nodes" || !Array.isArray(plan.endpointCatalog)
        || !plan.endpointExpectations || typeof plan.endpointExpectations !== "object"
        || Array.isArray(plan.endpointExpectations)) {
      throw new Error("Invalid native benchmark plan");
    }
    return {
      ...template,
      schemaVersion: plan.schemaVersion,
      generatedFrom: plan.generatedFrom,
      endpointCatalog: plan.endpointCatalog,
      endpointExpectations: plan.endpointExpectations,
    };
  } finally {
    await rm(workspace, { recursive: true, force: true });
  }
}

async function main(): Promise<void> {
  const app = loadAppConfig();
  const secure = await loadSecureConfig(app.secureConfigPath);
  const output = path.resolve(process.argv[2] || "vpn-testing/test-plan.json");
  const templatePath = path.resolve(process.argv[3] || "vpn-testing/test-plan.json");
  const template = JSON.parse(await readFile(templatePath, "utf8")) as JsonObject;
  const planner = process.env.VPN_PANEL_BENCHMARK_PLANNER;
  const plan = planner ? await nativeBenchmark(template, secure, planner) : await renderVpnTestPlan(template, secure);
  await writeFile(output, `${JSON.stringify(plan, null, 2)}\n`);
  console.log(`rendered ${output} from ${secure.nodes.filter((node) => node.enabled).length} enabled endpoints`);
}

if (import.meta.url === `file://${process.argv[1]}`) await main();
