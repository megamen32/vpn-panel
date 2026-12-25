import { spawnSync } from "node:child_process";
import { readFile } from "node:fs/promises";
import path from "node:path";
import {
  loadTelegramTransparentLaneConfig,
  renderTelegramTransparentLaneCandidate,
  type TelegramCandidatePlanner,
} from "../telegram-transparent-lane.js";

const basePath = path.join(process.cwd(), "deploy/server-88/xray/config.json");
const base = JSON.parse(await readFile(basePath, "utf8")) as Record<string, any>;
const lane = await loadTelegramTransparentLaneConfig();
const planner = process.env.VPN_PANEL_TELEGRAM_CANDIDATE_PLANNER;
const project: TelegramCandidatePlanner | undefined = planner
  ? (input) => {
    const message = "selected Rust Telegram candidate planner failed";
    if (!path.isAbsolute(planner)) throw new Error(`${message}: expected absolute path`);
    const result = spawnSync(planner, ["telegram-lane-candidate", "--json"], {
      input: JSON.stringify(input), encoding: "utf8", maxBuffer: 1024 * 1024, timeout: 5000,
      env: process.platform === "win32" && process.env.SystemRoot ? { SystemRoot: process.env.SystemRoot } : {},
    });
    if (result.error || result.status !== 0) throw new Error(message);
    return JSON.parse(result.stdout);
  }
  : undefined;
const candidate = renderTelegramTransparentLaneCandidate(base, lane, project);
process.stdout.write(`${JSON.stringify(candidate, null, 2)}\n`);
