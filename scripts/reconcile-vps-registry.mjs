#!/usr/bin/env node
/**
 * Reconcile the managed public Hysteria2 endpoint nodes from deploy/vpn-fleet.json.
 *
 * Dry-run is the default. --apply changes only address/port/SNI/query and
 * exit_vps_id on de-hysteria2, us-hysteria2 and fi-hysteria2. It preserves
 * transport settings and all unrelated secure.json nodes. The vpn2 route
 * deliberately keeps its Finland client relay in clientRoute.
 */
import { chmodSync, chownSync, copyFileSync, existsSync, readFileSync, renameSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { execFileSync } from "node:child_process";

const args = new Set(process.argv.slice(2));
const apply = args.has("--apply");
const restart = args.has("--restart");
const root = process.cwd();
const fleet = JSON.parse(readFileSync(join(root, "deploy/vpn-fleet.json"), "utf8"));
const securePath = process.env.VPN_PANEL_SECURE_CONFIG || "/etc/vpn-panel/secure.json";
const endpointToFleet = new Map(
  ["vpn2", "vusa", "finland"].map((id) => [fleet[id].endpoint, { id, target: fleet[id] }]),
);
const config = JSON.parse(readFileSync(securePath, "utf8"));
const nodes = Array.isArray(config.nodes) ? config.nodes : [];
const changes = [];

for (const [endpoint, item] of endpointToFleet) {
  const node = nodes.find((candidate) => candidate.id === endpoint);
  if (!node) throw new Error("secure.json is missing managed endpoint " + endpoint);
  const route = item.target.clientRoute || {};
  const address = String(route.address || item.target.address);
  const port = Number(route.port || item.target.transport?.port || 24443);
  const sni = String(route.sni || item.target.transport?.sni || item.target.domain);
  const exitVpsId = String(item.target.vpsId || ({
    vpn2: "vpn2-example-com",
    vusa: "192-0-2-10",
    finland: "finland-helsinki",
  }[item.id]));
  const nextQuery = { ...(node.query || {}), sni };
  const next = { ...node, address, port, sni, query: nextQuery, exit_vps_id: exitVpsId };
  const changed = ["address", "port", "sni", "exit_vps_id"].some((key) => String(node[key] ?? "") !== String(next[key] ?? "")) ||
    JSON.stringify(node.query || {}) !== JSON.stringify(nextQuery);
  changes.push({
    endpoint,
    registryId: item.id,
    changed,
    before: { address: node.address, port: node.port, sni: node.sni, exit_vps_id: node.exit_vps_id, querySni: node.query && node.query.sni },
    after: { address: next.address, port: next.port, sni: next.sni, exit_vps_id: next.exit_vps_id, querySni: next.query.sni },
    via: route.via || null,
  });
  if (changed) Object.assign(node, next);
}

console.log(JSON.stringify({ mode: apply ? "apply" : "dry-run", securePath, changes }, null, 2));
if (!apply || !changes.some((item) => item.changed)) process.exit(0);

const info = statSync(securePath);
const stamp = new Date().toISOString().replace(/[-:.TZ]/g, "").slice(0, 14);
const backup = securePath + ".bak-vps-registry-" + stamp;
copyFileSync(securePath, backup);
chmodSync(backup, info.mode & 0o777);
try { chownSync(backup, info.uid, info.gid); } catch {}
const tmp = securePath + ".vps-registry.tmp";
writeFileSync(tmp, JSON.stringify(config, null, 2) + "\n", { mode: info.mode & 0o777 });
try { chownSync(tmp, info.uid, info.gid); } catch {}
renameSync(tmp, securePath);
chmodSync(securePath, info.mode & 0o777);
try { chownSync(securePath, info.uid, info.gid); } catch {}
if (restart) execFileSync("systemctl", ["restart", "autovpnallowip.service"], { stdio: "inherit" });
console.log("updated secure.json; backup=" + backup);
