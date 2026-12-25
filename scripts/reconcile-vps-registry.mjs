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
import { isAbsolute, join, basename, dirname, resolve } from "node:path";
import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";

function planInRust(planner, endpoints) {
  if (!planner) return null;
  const message = "native VPS registry planner failed";
  if (!isAbsolute(planner)) throw new Error(message + ": expected an absolute executable");
  const input = [...endpoints].map(([endpoint, { id: registryId, target }]) => ({
    endpoint, registryId, address: target.address, domain: target.domain, vpsId: target.vpsId,
    clientRoute: target.clientRoute && {
      address: target.clientRoute.address, port: target.clientRoute.port, sni: target.clientRoute.sni,
    },
    transport: target.transport && { port: target.transport.port, sni: target.transport.sni },
  }));
  try {
    const output = JSON.parse(execFileSync(planner, ["vps-registry-plan", "--json"], {
      encoding: "utf8", input: JSON.stringify(input), timeout: 5000, maxBuffer: 128 * 1024,
      stdio: ["pipe", "pipe", "pipe"], env: {},
    }));
    if (!Array.isArray(output) || output.length !== input.length ||
        !output.every((item, index) => item?.endpoint === input[index].endpoint && item.registryId === input[index].registryId &&
          typeof item.address === "string" && item.address.length > 0 &&
          Number.isInteger(item.port) && item.port > 0 && item.port <= 65535 &&
          typeof item.sni === "string" && item.sni.length > 0 &&
          typeof item.exitVpsId === "string" && item.exitVpsId.length > 0)) throw new Error(message);
    return new Map(output.map((item) => [item.endpoint, item]));
  } catch {
    throw new Error(message);
  }
}

function legacyTarget(id, target) {
  const route = target.clientRoute || {};
  return {
    address: String(route.address || target.address),
    port: Number(route.port || target.transport?.port || 24443),
    sni: String(route.sni || target.transport?.sni || target.domain),
    exitVpsId: String(target.vpsId || ({
      vpn2: "vpn2-example-com",
      vusa: "192-0-2-10",
      finland: "finland-helsinki",
    }[id])),
  };
}

const args = new Set(process.argv.slice(2));
const apply = args.has("--apply");
const restart = args.has("--restart");
const root = process.cwd();
const securePath = process.env.VPN_PANEL_SECURE_CONFIG || "/etc/vpn-panel/secure.json";
const fixtureOwner = process.env.VPN_PANEL_LEGACY_SECURE_FIXTURE === "1";
const rollbackArgs = [...args].filter(arg => arg.startsWith("--fixture-rollback="));
if (rollbackArgs.length && !fixtureOwner) throw new Error("fixture rollback requires disposable owner");
if (fixtureOwner && (restart || basename(securePath) !== "secure.json" || resolve(securePath) !== securePath)) {
  throw new Error("fixture owner rejects service restart or noncanonical path");
}
const bridge = fixtureOwner ? await import("../src/secure-owner-fence.ts") : null;
const splice = fixtureOwner ? await import("../src/legacy-secure-vps-splice.ts") : null;
const fixtureRoot = dirname(securePath);
const sha = bytes => createHash("sha256").update(bytes).digest("hex");
if (rollbackArgs.length) {
  if (rollbackArgs.length !== 1 || args.size !== 1) throw new Error("invalid fixture rollback request");
  const pair = rollbackArgs[0].slice("--fixture-rollback=".length).split(",");
  if (pair.length !== 2 || !pair.every(d => /^[a-f0-9]{64}$/.test(d))) throw new Error("invalid fixture rollback revision");
  const [backupRevision, expectedPost] = pair;
  const before = await bridge.readFixtureLegacyBackup(fixtureRoot, backupRevision);
  await bridge.writeFixtureLegacySecure(fixtureRoot, expectedPost, before, undefined, true);
  console.log("fixture rollback confirmed");
  process.exit(0);
}
const fleet = JSON.parse(readFileSync(join(root, "deploy/vpn-fleet.json"), "utf8"));
const endpointToFleet = new Map(
  ["vpn2", "vusa", "finland"].map((id) => [fleet[id].endpoint, { id, target: fleet[id] }]),
);
const fixtureRaw = bridge ? await bridge.readFixtureLegacySecure(fixtureRoot) : null;
if (fixtureRaw && splice) splice.spliceFixtureRegistryNodes(fixtureRaw, []); // admit owner/identities before planner
const nativePlan = planInRust(process.env.VPN_PANEL_VPS_RECONCILE_PLANNER, endpointToFleet);
const raw = fixtureRaw ?? readFileSync(securePath);
const config = JSON.parse(raw.toString("utf8"));
const nodes = Array.isArray(config.nodes) ? config.nodes : [];
const changes = [];

for (const [endpoint, item] of endpointToFleet) {
  const node = nodes.find((candidate) => candidate.id === endpoint);
  if (!node) throw new Error("secure.json is missing managed endpoint " + endpoint);
  const route = item.target.clientRoute || {};
  const { address, port, sni, exitVpsId } = nativePlan?.get(endpoint) ?? legacyTarget(item.id, item.target);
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
if (bridge && splice) {
  const planned = changes.filter(item => item.changed).map(item => ({endpoint: item.endpoint,
    address: item.after.address, port: item.after.port, sni: item.after.sni, exitVpsId: item.after.exit_vps_id}));
  const candidate = splice.spliceFixtureRegistryNodes(raw, planned);
  await bridge.writeFixtureLegacySecure(fixtureRoot, sha(raw), candidate, undefined, true);
  console.log("fixture registry updated; protected digest backup committed");
  process.exit(0);
}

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
