import { spawnSync } from "node:child_process";
import { isAbsolute } from "node:path";
import { z } from "zod";

export type RegionalRouteFacts = {
  usTcpSocks: boolean;
  proxy5: boolean;
  smartAivpn: boolean;
  smartUsUdp: boolean;
};

const planSchema = z.object({
  fullUsSplit: z.boolean(),
  smartUsSplit: z.boolean(),
  smartUsTcpOverride: z.enum(["none", "proxy5", "smart-aivpn"]),
  smartDeOverride: z.boolean(),
  smartUsUdpOverride: z.boolean(),
}).strict();

type RegionalRoutePlan = z.infer<typeof planSchema>;

export function legacyRegionalRoutePlan(facts: RegionalRouteFacts): RegionalRoutePlan {
  return {
    fullUsSplit: facts.usTcpSocks,
    smartUsSplit: facts.usTcpSocks || facts.proxy5,
    smartUsTcpOverride: facts.proxy5 ? "proxy5" : facts.smartAivpn ? "smart-aivpn" : "none",
    smartDeOverride: facts.smartAivpn,
    smartUsUdpOverride: facts.smartAivpn && facts.smartUsUdp,
  };
}

/** The planner receives only four booleans. Actual Xray config stays at the caller. */
export function nativeRegionalRoutePlan(binary: string, facts: RegionalRouteFacts): RegionalRoutePlan {
  if (!isAbsolute(binary)) throw new Error("native Xray regional route planner requires an absolute executable path");
  const result = spawnSync(binary, ["xray-regional-route", "--json"], {
    input: JSON.stringify(facts), encoding: "utf8", shell: false, windowsHide: true,
    timeout: 3000, killSignal: "SIGKILL", maxBuffer: 2048,
    env: process.platform === "win32" && process.env.SystemRoot ? { SystemRoot: process.env.SystemRoot } : {},
  });
  if (result.error || result.status !== 0) throw new Error("native Xray regional route planner failed");
  let value: unknown;
  try { value = JSON.parse(result.stdout) as unknown; } catch { value = null; }
  const parsed = planSchema.safeParse(value);
  if (!parsed.success) throw new Error("native Xray regional route planner returned invalid output");
  return parsed.data;
}
