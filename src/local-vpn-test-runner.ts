import { execFile } from "node:child_process";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);

export async function runLocalVpnTestMatrix(options: {
  scriptPath: string;
  profile: "quick" | "benchmark";
  targets: string[];
  endpoints?: string[];
  checks?: string[];
  env: NodeJS.ProcessEnv;
  timeoutMs: number;
}): Promise<string> {
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    ...options.env,
    DIAGNOSTIC_SUBSCRIPTION: "1",
    PROFILE: options.profile,
    TARGETS: options.targets.join(" "),
  };
  if (options.endpoints !== undefined) env.ENDPOINTS = options.endpoints.join(",");
  if (options.checks !== undefined) env.CHECKS = options.checks.join(",");
  const { stdout } = await execFileAsync("bash", [options.scriptPath], {
    env, timeout: options.timeoutMs, maxBuffer: 2 * 1024 * 1024,
  });
  return stdout;
}
