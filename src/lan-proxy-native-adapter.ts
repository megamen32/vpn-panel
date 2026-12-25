import { spawnSync } from "node:child_process";
import { isAbsolute } from "node:path";
import { type LanLane } from "./lan-proxy-contract.js";
import type { SecureConfig, SecureNode } from "./secure-config.js";

function readIndices(output: string, count: number): number[] {
  const invalid = () => new Error("server-44 native LAN endpoint planner returned invalid positions");
  let value: unknown;
  try { value = JSON.parse(output) as unknown; } catch { throw invalid(); }
  if (!Array.isArray(value) || !value.every((item, index) =>
    Number.isInteger(item) && item >= 0 && item < count && (index === 0 || item > value[index - 1]))) {
    throw invalid();
  }
  return value as number[];
}

/** Privileged material stays in Node; Rust only sees lane-membership facts and positions. */
export function nativeLanLaneSelector(binary: string): (secure: SecureConfig, lane: LanLane) => SecureNode[] {
  if (!isAbsolute(binary)) throw new Error("server-44 native LAN endpoint planner requires an absolute executable path");
  return ({ nodes }, lane) => {
    const input = JSON.stringify(nodes.map(({ kind, enabled, id }) => ({
      kind, enabled, matchesRegion: id.startsWith(`${lane.region}-`),
    })));
    if (Buffer.byteLength(input) > 256 * 1024) throw new Error("server-44 native LAN endpoint planner input exceeds 256 KiB");
    const result = spawnSync(binary, ["lan-lane-selection", "--json"], {
      input, encoding: "utf8", shell: false, windowsHide: true,
      timeout: 3000, killSignal: "SIGKILL", maxBuffer: 256 * 1024,
      env: process.platform === "win32" && process.env.SystemRoot ? { SystemRoot: process.env.SystemRoot } : {},
    });
    if (result.error || result.status !== 0) throw new Error("server-44 native LAN endpoint planner failed");
    const indices = readIndices(result.stdout, nodes.length);
    if (!indices.length) throw new Error(`LAN ${lane.id} lane has no enabled compatible endpoints`);
    return indices.map((index) => nodes[index]);
  };
}
