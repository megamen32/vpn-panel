import { spawnSync } from "node:child_process";
import path from "node:path";
import type { RoutingRule } from "../routing-rules.js";
import { loadRestrictedServicesCatalog, mergeRestrictedServiceRoutes, type RestrictedServicesCatalog } from "../restricted-services.js";
import { loadSmartDnsPolicy, saveSmartDnsPolicy } from "../smart-dns-policy.js";

function projectViaRust(catalog: RestrictedServicesCatalog, planner: string | undefined): RoutingRule[] | undefined {
  if (!planner) return undefined;
  const error = "selected Rust restricted policy planner failed";
  if (!path.isAbsolute(planner)) throw new Error(`${error}: expected an absolute executable path`);
  const services = catalog.services.map(({ id, route, domains }) => ({ id, route, domains }));
  const result = spawnSync(planner, ["restricted-policy-projection", "--json"], {
    input: JSON.stringify(services), encoding: "utf8", maxBuffer: 1024 * 1024, timeout: 5000,
    env: process.platform === "win32" && process.env.SystemRoot ? { SystemRoot: process.env.SystemRoot } : {},
  });
  if (result.error || result.status !== 0) throw new Error(error);
  const rules = JSON.parse(result.stdout);
  const expected = services.flatMap(({ id, route, domains }) =>
    route === "monitor" ? [] : domains.map((text) => ({ id: `restricted:${id}:${text}`, text })));
  if (!Array.isArray(rules) || rules.length !== expected.length) throw new Error(error);
  return rules.map((rule, index): RoutingRule => {
    const { id, text } = expected[index];
    const through = rule?.through?.[0];
    if (rule?.id !== id || rule.text !== text || rule.match !== "suffix" ||
      !Array.isArray(rule.through) || rule.through.length !== 1 || (through !== "vpn2" && through !== "vusa") ||
      JSON.stringify(rule.conditions) !== '["externalDns","internalDns","vpn"]') throw new Error(error);
    return { id, text, match: "suffix", through: [through], conditions: ["externalDns", "internalDns", "vpn"] };
  });
}

async function main(): Promise<void> {
  const catalog = await loadRestrictedServicesCatalog();
  const current = await loadSmartDnsPolicy();
  const generated = projectViaRust(catalog, process.env.VPN_PANEL_RESTRICTED_POLICY_PLANNER);
  const merged = mergeRestrictedServiceRoutes(current, catalog, generated);
  const saved = await saveSmartDnsPolicy(merged);
  console.log(`SmartDNS policy synchronized: ${saved.rules.length} unified rules`);
}

main().catch((error: unknown) => {
  console.error(error instanceof Error ? error.stack ?? error.message : String(error));
  process.exitCode = 1;
});
