import { readFile } from "node:fs/promises";
import path from "node:path";

import { renderLanSmartEdgeConfig, renderLanSmartEdgeWithTelegramTproxy, withRegionalFiHysteria2TelegramLane, withRegionalFiTelegramLane, withTelegramProxy5Tcp, type XrayObject } from "../lan-smart-edge.js";
import { loadAppConfig } from "../config.js";
import { createPool } from "../db.js";
import { loadSecureConfig } from "../secure-config.js";
import { regionalRelayServerConfig } from "../xray-configs.js";
import { loadTelegramTransparentLaneConfig } from "../telegram-transparent-lane.js";

const sourcePath = process.env.LAN_SMART_EDGE_SOURCE_CONFIG
  || path.join(process.cwd(), "deploy/server-88/xray/config.json");
const listenAddress = process.env.LAN_SMART_EDGE_LISTEN_IP || "10.77.0.40";
const enableTelegramTproxy = process.env.LAN_SMART_EDGE_TPROXY === "1";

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
  ? renderLanSmartEdgeWithTelegramTproxy(base, listenAddress, await loadTelegramTransparentLaneConfig())
  : renderLanSmartEdgeConfig(base, listenAddress);
if (enableTelegramTproxy) {
  const secure = await loadSecureConfig(process.env.VPN_PANEL_SECURE_CONFIG || "/etc/vpn-panel/secure.json");
  rendered = withTelegramProxy5Tcp(rendered, secure.server_configs["regional-relays"] || {});
}
process.stdout.write(`${JSON.stringify(rendered, null, 2)}\n`);
