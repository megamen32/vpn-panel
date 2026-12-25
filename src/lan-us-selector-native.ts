import { spawnSync } from "node:child_process";
import { isAbsolute } from "node:path";
import { z } from "zod";
import { LAN_US_TRANSPORT_TAGS, type UsLaneSelector, type VusaEdgePlanner } from "./lan-us-config.js";

const position = z.number().int().min(0).max(3);
const response = z.discriminatedUnion("status", [
  z.object({ status: z.literal("no-enabled") }).strict(),
  z.object({ status: z.literal("missing-outbound") }).strict(),
  z.object({ status: z.literal("selected"), positions: z.array(position).min(1).max(4), fallback: position }).strict(),
]);

/** The sole native input is filter mode and four membership bits in contract order. */
export function nativeLanUsSelector(binary: string): UsLaneSelector {
  if (!isAbsolute(binary)) throw new Error("native server-88 US lane selector requires an absolute executable path");
  return ({ catalogFiltered, present }) => {
    const result = spawnSync(binary, ["lan-us-selector", "--json"], {
      input: JSON.stringify({ catalogFiltered, present }), encoding: "utf8", shell: false,
      windowsHide: true, timeout: 3000, killSignal: "SIGKILL", maxBuffer: 1024,
      env: process.platform === "win32" && process.env.SystemRoot ? { SystemRoot: process.env.SystemRoot } : {},
    });
    if (result.error || result.status !== 0) throw new Error("native server-88 US lane selector failed");
    let value: unknown;
    try { value = JSON.parse(result.stdout) as unknown; } catch { value = null; }
    const parsed = response.safeParse(value);
    const invalid = () => new Error("native server-88 US lane selector returned invalid output");
    if (!parsed.success) throw invalid();
    const plan = parsed.data;
    if (plan.status === "no-enabled") throw new Error("US LAN transport pool has no enabled endpoint");
    if (plan.status === "missing-outbound") throw new Error("US LAN transport pool is missing an outbound");
    if (!plan.positions.includes(plan.fallback) || !plan.positions.every((index, i) =>
      present[index] && (i === 0 || index > plan.positions[i - 1]))) throw invalid();
    return {
      selector: plan.positions.map((index) => LAN_US_TRANSPORT_TAGS[index]),
      fallbackTag: LAN_US_TRANSPORT_TAGS[plan.fallback],
    };
  };
}

const nonnegativeIndex = z.number().int().nonnegative();
const vusaPlan = z.object({ insertBefore: nonnegativeIndex, remove: z.array(nonnegativeIndex) }).strict().nullable();

/** Only lane/class memberships are sent: no rule bodies, addresses, or domain names. */
export function nativeVusaEdgePlanner(binary: string): VusaEdgePlanner {
  if (!isAbsolute(binary)) throw new Error("native server-88 VUSA planner requires an absolute executable path");
  return (rules) => {
    const input = JSON.stringify(rules);
    if (Buffer.byteLength(input) > 256 * 1024) throw new Error("native server-88 VUSA planner input exceeds 256 KiB");
    const result = spawnSync(binary, ["lan-vusa-edge-plan", "--json"], {
      input, encoding: "utf8", shell: false, windowsHide: true,
      timeout: 3000, killSignal: "SIGKILL", maxBuffer: 256 * 1024,
      env: process.platform === "win32" && process.env.SystemRoot ? { SystemRoot: process.env.SystemRoot } : {},
    });
    if (result.error || result.status !== 0) throw new Error("native server-88 VUSA planner failed");
    let value: unknown;
    try { value = JSON.parse(result.stdout) as unknown; } catch { value = undefined; }
    const parsed = vusaPlan.safeParse(value);
    const invalid = () => new Error("native server-88 VUSA planner returned invalid output");
    if (!parsed.success) throw invalid();
    const plan = parsed.data;
    if (plan && (!rules[plan.insertBefore] || plan.remove.some((index, i) =>
      index >= rules.length || index === plan.insertBefore || (i > 0 && index <= plan.remove[i - 1])))) throw invalid();
    return plan;
  };
}
