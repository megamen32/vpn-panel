import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import path from "node:path";

let cached: string | undefined;

/** Execute the candidate policy itself; command mocks never duplicate Rust decisions. */
export function plannerBinary(): string {
  if (cached) return cached;
  const supplied = process.env.BEZ_PLAN_TEST_BIN;
  if (supplied) {
    if (!existsSync(supplied)) throw new Error("BEZ_PLAN_TEST_BIN is unavailable");
    cached = supplied;
    return cached;
  }
  const manifest = path.join(process.cwd(), "rust/bez-autoheal/Cargo.toml");
  const buildEnv = { ...process.env };
  if (!buildEnv.BEZ_SOURCE_COMMIT) {
    const revision = spawnSync("git", ["rev-parse", "--verify", "HEAD"], { cwd: process.cwd(), encoding: "utf8" });
    const value = revision.status === 0 ? revision.stdout.trim() : "";
    if (/^[0-9a-f]{40}$/.test(value)) buildEnv.BEZ_SOURCE_COMMIT = value;
  }
  const result = spawnSync("cargo", ["+1.82.0", "build", "--manifest-path", manifest, "-p", "bez-plan", "--jobs", "1", "--message-format=json"], {
    encoding: "utf8", timeout: 180_000, maxBuffer: 8 * 1024 * 1024, env: buildEnv,
  });
  if (result.status !== 0) throw new Error(`candidate Rust planner build failed: ${result.error ?? result.stderr}`);
  for (const line of result.stdout.split("\n")) {
    if (!line.startsWith("{")) continue;
    const event = JSON.parse(line) as { reason?: string; target?: { name?: string }; executable?: string };
    if (event.reason === "compiler-artifact" && event.target?.name === "bez-plan" && event.executable) cached = event.executable;
  }
  if (!cached) throw new Error("candidate Rust planner executable missing from Cargo output");
  return cached;
}
