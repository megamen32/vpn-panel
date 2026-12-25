import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { chmod, copyFile, lstat, mkdir, readFile, writeFile } from "node:fs/promises";
import path from "node:path";

const CONFIG = "deploy/server-88/telegram-transparent-lane.json";
const LINUX_MAX_BINARY_BYTES = 64 * 1024 * 1024;

function sha256(bytes) {
  return createHash("sha256").update(bytes).digest("hex");
}

function git(root, args) {
  return execFileSync("git", args, { cwd: root, timeout: 5000, maxBuffer: 128 * 1024 });
}

function nativeText(bin, args, cwd) {
  return execFileSync(bin, args, {
    cwd, env: {}, encoding: "utf8", timeout: 5000, maxBuffer: 128 * 1024, stdio: ["ignore", "pipe", "pipe"],
  });
}

async function ordinaryFile(file, limit) {
  const stat = await lstat(file);
  if (!stat.isFile() || stat.size < 1 || stat.size > limit) throw new Error("expected a bounded ordinary package file");
  return readFile(file);
}

async function releaseInputs(root, revision) {
  if (!/^[0-9a-f]{40}$/.test(revision) || git(root, ["rev-parse", "HEAD"]).toString("utf8").trim() !== revision) {
    throw new Error("requested release revision does not match the panel checkout");
  }
  const canonical = git(root, ["show", revision + ":" + CONFIG]);
  if (!(await ordinaryFile(path.join(root, CONFIG), 64 * 1024)).equals(canonical)) {
    throw new Error("Telegram lane configuration differs from the requested release revision");
  }
  const cargo = git(root, ["show", revision + ":rust/bez-autoheal/Cargo.toml"]).toString("utf8");
  const workspace = cargo.split(/\r?\n\[/).find((section) => /^workspace\.package\]/.test(section));
  const version = /^version *= *"([^"]+)"$/m.exec(workspace ?? "")?.[1];
  if (!version) throw new Error("the requested release lacks the planner version");
  return { canonical, version };
}

async function verifyPayload(artifact, receipt, { canonical, version }) {
  const { sourceRevision, architecture, plannerSha256, configurationSha256 } = receipt;
  if (receipt.schema !== "bez.panel-planner.v1" || architecture !== process.arch ||
      !/^[0-9a-f]{64}$/.test(plannerSha256) || !/^[0-9a-f]{64}$/.test(configurationSha256)) {
    throw new Error("invalid native panel planner receipt");
  }
  const bin = path.join(artifact, "bin", "bez-plan");
  if (sha256(await ordinaryFile(bin, LINUX_MAX_BINARY_BYTES)) !== plannerSha256) throw new Error("planner SHA-256 mismatch");
  const config = await ordinaryFile(path.join(artifact, CONFIG), 64 * 1024);
  if (!config.equals(canonical) || sha256(config) !== configurationSha256) {
    throw new Error("packaged lane config does not match the source and receipt");
  }
  const identity = JSON.parse(nativeText(bin, ["engine-version", "--json"], artifact));
  if (identity?.source_revision !== sourceRevision || identity.version !== version ||
      identity.engine !== "bez-autoheal" || identity.schema_version !== 1) {
    throw new Error("planner identity does not match requested release revision or version");
  }
  const text = nativeText(bin, ["telegram-lane-validation-file"], artifact);
  const report = JSON.parse(text);
  if (report?.kind !== "telegram-transparent-lane-validation" || report.status !== "validation-only" || report.liveApply !== false) {
    throw new Error("packaged planner did not produce the native Telegram validation report");
  }
  return text;
}

export async function verifyPanelNativeValidatorPackage({ root, artifact }) {
  if (process.platform !== "linux" || !path.isAbsolute(artifact)) {
    throw new Error("expected an absolute Linux native validator package path");
  }
  const receipt = JSON.parse(await ordinaryFile(path.join(artifact, "planner-receipt.json"), 16 * 1024));
  return verifyPayload(artifact, receipt, await releaseInputs(root, receipt.sourceRevision));
}

/** Stage into the build's private temporary directory; only buildProject publishes it. */
export async function stagePanelLinuxValidator({ root, staging, planner, plannerSha256, revision }) {
  if (process.platform !== "linux") throw new Error("Linux panel packaging requires a Linux build host");
  if (!path.isAbsolute(planner) || !/^[0-9a-f]{64}$/.test(plannerSha256) || !/^[0-9a-f]{40}$/.test(revision)) {
    throw new Error("Linux panel packaging requires an absolute --planner, --planner-sha256 and full --revision");
  }
  const release = await releaseInputs(root, revision);
  const stat = await lstat(planner);
  if (!stat.isFile() || stat.size < 1 || stat.size > LINUX_MAX_BINARY_BYTES) {
    throw new Error("expected a bounded ordinary prebuilt Linux planner file");
  }
  const artifact = path.join(staging, "native-panel");
  const bin = path.join(artifact, "bin", "bez-plan");
  await mkdir(path.dirname(bin), { recursive: true });
  await copyFile(planner, bin);
  await chmod(bin, 0o755);
  const config = path.join(artifact, CONFIG);
  await mkdir(path.dirname(config), { recursive: true });
  await writeFile(config, release.canonical);
  const receipt = { schema: "bez.panel-planner.v1", sourceRevision: revision, architecture: process.arch,
    plannerSha256, configurationSha256: sha256(release.canonical) };
  await verifyPayload(artifact, receipt, release);
  await writeFile(path.join(artifact, "planner-receipt.json"), JSON.stringify(receipt, null, 2) + "\n");
  await writeFile(path.join(artifact, "package.json"), JSON.stringify({
    private: true, scripts: { "validate:telegram-lane": "./bin/bez-plan telegram-lane-validation-file" },
  }, null, 2) + "\n");
}
