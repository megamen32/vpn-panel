import { spawnSync } from "node:child_process";
import { readFile } from "node:fs/promises";
import path from "node:path";

import { renderLanSmartEdgeConfig, renderLanSmartEdgeWithTelegramTproxy, withRegionalFiHysteria2TelegramLane, withRegionalFiTelegramLane, withTelegramProxy5Tcp, type LanListenerProjection, type XrayObject } from "../lan-smart-edge.js";
import { loadAppConfig } from "../config.js";
import { createPool } from "../db.js";
import { loadSecureConfig } from "../secure-config.js";
import { regionalRelayServerConfig } from "../xray-configs.js";
import { loadTelegramTransparentLaneConfig } from "../telegram-transparent-lane.js";

const sourcePath = process.env.LAN_SMART_EDGE_SOURCE_CONFIG
  || path.join(process.cwd(), "deploy/server-88/xray/config.json");
const listenAddress = process.env.LAN_SMART_EDGE_LISTEN_IP || "10.77.0.40";
const enableTelegramTproxy = process.env.LAN_SMART_EDGE_TPROXY === "1";

const planner = process.env.VPN_PANEL_LAN_EDGE_LISTENER_PLANNER;
const project: LanListenerProjection | undefined = planner
  ? (tags, bind) => {
    const message = "selected Rust LAN listener planner failed";
    if (!path.isAbsolute(planner)) throw new Error(`${message}: expected absolute path`);
    const result = spawnSync(planner, ["lan-smart-edge-listeners", "--json"], {
      input: JSON.stringify({ tags, listenAddress: bind }), encoding: "utf8", maxBuffer: 128 * 1024, timeout: 5000,
      env: process.platform === "win32" && process.env.SystemRoot ? { SystemRoot: process.env.SystemRoot } : {},
    });
    if (result.error || result.status !== 0) throw new Error(message);
    const output = JSON.parse(result.stdout);
    if (!Array.isArray(output?.indices) || output.listenAddress !== bind) throw new Error(message);
    return output.indices;
  }
  : undefined;

let base = JSON.parse(await readFile(sourcePath, "utf8")) as XrayObject;
if (process.env.LAN_SMART_EDGE_INCLUDE_FI === "1") {
  let regional: XrayObject;
  if (process.env.LAN_SMART_EDGE_REGIONAL_CONFIG) {
    regional = JSON.parse(await readFile(process.env.LAN_SMART_EDGE_REGIONAL_CONFIG, "utf8")) as XrayObject;
  } else {
    const app = loadAppConfig();
    const secure = await loadSecureConfig(app.secureConfigPath);
    const pool = createPool(app);
    try {
      regional = await regionalRelayServerConfig(pool, secure) as XrayObject;
    } finally {
      await pool.end();
    }
  }
  base = process.env.LAN_SMART_EDGE_FI_MODE === "hysteria2"
    ? withRegionalFiHysteria2TelegramLane(base, regional)
    : withRegionalFiTelegramLane(base, regional);
}
let rendered = enableTelegramTproxy
  ? renderLanSmartEdgeWithTelegramTproxy(base, listenAddress, await loadTelegramTransparentLaneConfig(), project)
  : renderLanSmartEdgeConfig(base, listenAddress, project);
if (enableTelegramTproxy) {
  const secure = await loadSecureConfig(process.env.VPN_PANEL_SECURE_CONFIG || "/etc/vpn-panel/secure.json");
  rendered = withTelegramProxy5Tcp(rendered, secure.server_configs["regional-relays"] || {});
}
process.stdout.write(`${JSON.stringify(rendered, null, 2)}\n`);
