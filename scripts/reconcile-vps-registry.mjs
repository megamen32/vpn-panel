#!/usr/bin/env node
// Compatibility for existing "node scripts/reconcile-vps-registry.mjs" callers.
import { spawnSync } from "node:child_process";

const result = spawnSync(process.env.BEZ_PANEL_BIN || "/usr/local/lib/vpn-panel/bez-panel-server",
  ["reconcile-vps-registry", ...process.argv.slice(2)], { stdio: "inherit" });
if (result.error) throw result.error;
process.exitCode = result.status ?? 1;
