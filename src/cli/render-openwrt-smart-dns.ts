import { spawnSync } from "node:child_process";
import { mkdir, rename, writeFile } from "node:fs/promises";
import path from "node:path";

import { loadOpenWrtSmartDnsPolicy, openWrtRoutingRules, renderOpenWrtAddressRules } from "../openwrt-smart-dns.js";
import type { SmartDnsPolicy } from "../smart-dns-policy.js";

function outputPath(argv: string[]): string | null {
  if (!argv.length) return null;
  if (argv.length === 2 && argv[0] === "--output" && argv[1]) return argv[1];
  if (argv.length === 1 && argv[0].startsWith("--output=")) return argv[0].slice("--output=".length);
  throw new Error("usage: render-openwrt-smart-dns [--output PATH]");
}

function renderWithPlanner(policy: SmartDnsPolicy, planner: string): string {
  if (!path.isAbsolute(planner)) throw new Error("VPN_PANEL_OPENWRT_PLANNER must be an absolute path");
  const rules = openWrtRoutingRules(policy).map(({ text, match, through, conditions }) => ({
    text, match, through, conditions,
  }));
  const result = spawnSync(planner, ["openwrt-dns-rules", "--json"], {
    input: JSON.stringify({ schemaVersion: 1, rules }),
    encoding: "utf8",
    timeout: 15_000,
    maxBuffer: 4 * 1024 * 1024,
    shell: false,
  });
  if (result.error) throw new Error("OpenWrt native planner failed to run", { cause: result.error });
  if (result.status !== 0 || !result.stdout.endsWith("\n")) {
    throw new Error("OpenWrt native planner failed or returned an incomplete render");
  }
  return result.stdout;
}

async function main(): Promise<void> {
  const output = outputPath(process.argv.slice(2));
  const policy = await loadOpenWrtSmartDnsPolicy();
  const planner = process.env.VPN_PANEL_OPENWRT_PLANNER;
  const rendered = planner ? renderWithPlanner(policy, planner) : renderOpenWrtAddressRules(policy);
  if (!output) {
    process.stdout.write(rendered);
    return;
  }
  await mkdir(path.dirname(output), { recursive: true });
  const temporary = `${output}.tmp-${process.pid}`;
  await writeFile(temporary, rendered, "utf8");
  await rename(temporary, output);
  console.log(`Rendered ${rendered.trim().split("\n").length} OpenWrt SmartDNS rules to ${output}`);
}

main().catch((error: unknown) => {
  console.error(error instanceof Error ? error.stack ?? error.message : String(error));
  process.exitCode = 1;
});
