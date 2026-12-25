import { spawnSync } from "node:child_process";
import path from "node:path";
import { loadTelegramTransparentLaneConfig, renderTelegramTransparentLaneValidation } from "../telegram-transparent-lane.js";

const config = await loadTelegramTransparentLaneConfig();
const validator = process.env.VPN_PANEL_TELEGRAM_VALIDATOR;
if (!validator) {
  process.stdout.write(`${JSON.stringify(renderTelegramTransparentLaneValidation(config), null, 2)}\n`);
} else {
  if (!path.isAbsolute(validator)) throw new Error("VPN_PANEL_TELEGRAM_VALIDATOR must be an absolute executable path");
  const result = spawnSync(validator, ["telegram-lane-validation", "--json"], {
    input: JSON.stringify(config), encoding: "utf8", maxBuffer: 128 * 1024, timeout: 5000,
    env: process.platform === "win32" && process.env.SystemRoot ? { SystemRoot: process.env.SystemRoot } : {},
  });
  if (result.error || result.status !== 0) throw new Error("selected Rust Telegram validator rejected the configuration");
  const artifact = JSON.parse(result.stdout);
  if (!artifact || artifact.kind !== "telegram-transparent-lane-validation" || artifact.liveApply !== false) {
    throw new Error("selected Rust Telegram validator returned an invalid report");
  }
  process.stdout.write(`${JSON.stringify(artifact, null, 2)}\n`);
}
