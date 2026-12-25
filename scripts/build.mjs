#!/usr/bin/env node
import { execFileSync } from "node:child_process";
import { copyFile, lstat, mkdir, mkdtemp, realpath, rename, rm, writeFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { stagePanelLinuxValidator } from "./stage-panel-linux-validator.mjs";

export const projectRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

export function parseBuildArgs(args) {
  const usage = "Usage: build.mjs [--outDir directory] [--panel-linux --planner FILE --planner-sha256 HEX --revision SHA]";
  const names = { "--planner": "planner", "--planner-sha256": "plannerSha256", "--revision": "revision" };
  let outDir = "dist";
  let linux = false;
  const panelLinux = {};
  for (let i = 0; i < args.length; i += 1) {
    const flag = args[i];
    if (flag === "--panel-linux" && !linux) { linux = true; continue; }
    if (!args[i + 1] || args[i + 1].startsWith("--")) throw new Error(usage);
    if (flag === "--outDir") outDir = args[++i];
    else if (Object.hasOwn(names, flag) && !Object.hasOwn(panelLinux, names[flag])) panelLinux[names[flag]] = args[++i];
    else throw new Error(usage);
  }
  if (linux ? Object.keys(panelLinux).length !== 3 : Object.keys(panelLinux).length !== 0) throw new Error(usage);
  return linux ? { outDir, panelLinux } : { outDir };
}

/** Compile into a new directory and publish only a complete successful build. */
export async function buildProject({ root = projectRoot, outDir = "dist", panelLinux } = {}) {
  root = await realpath(root);
  const destination = path.resolve(root, outDir);
  const relative = path.relative(root, destination);
  if (relative !== "dist" && !relative.startsWith(".tmp/")) {
    throw new Error("Build output must be dist or a directory below project .tmp");
  }
  let current;
  try { current = await lstat(destination); } catch (error) { if (error.code !== "ENOENT") throw error; }
  if (current && (!current.isDirectory() || current.isSymbolicLink())) {
    throw new Error("Build output must be an ordinary directory, not a symlink");
  }
  let existingParent = path.dirname(destination);
  let realParent;
  for (;;) {
    try { realParent = await realpath(existingParent); break; }
    catch (error) {
      if (error.code !== "ENOENT") throw error;
      existingParent = path.dirname(existingParent);
    }
  }
  const resolvedDestination = path.resolve(realParent, path.relative(existingParent, destination));
  const resolvedRelative = path.relative(root, resolvedDestination);
  if (resolvedRelative !== "dist" && !resolvedRelative.startsWith(".tmp/")) {
    throw new Error("Build output parent escapes the approved build directories");
  }
  await mkdir(path.dirname(destination), { recursive: true });
  const staging = await mkdtemp(path.join(path.dirname(destination), "." + path.basename(destination) + ".build-"));
  const previous = staging + ".previous";
  let movedPrevious = false;
  try {
    if (panelLinux) await stagePanelLinuxValidator({ root, staging, ...panelLinux });
    try {
      execFileSync(process.execPath, [
        path.join(root, "node_modules/typescript/bin/tsc"),
        "-p", path.join(root, "tsconfig.json"),
        "--outDir", staging,
        "--noEmitOnError",
      ], { cwd: root, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], maxBuffer: 8 * 1024 * 1024 });
    } catch (error) {
      throw new Error("TypeScript build failed\n" + String(error.stdout || "") + String(error.stderr || ""), { cause: error });
    }
    for (const page of ["landing", "install", "login-body", "page-shell"]) {
      await copyFile(
        path.join(root, "rust/bez-panel-server/src/presentation_assets", page + ".html"),
        path.join(staging, "public-" + page + ".html"),
      );
    }
    await copyFile(path.join(root, "src/route_health_core.py"), path.join(staging, "route_health_core.py"));
    if (await lstat(path.join(staging, "bez-smart-dns-core.js")).catch(error => { if (error.code !== "ENOENT") throw error; return null; })) {
      const { bezSmartDnsCompilerPython } = await import(pathToFileURL(path.join(staging, "bez-smart-dns-core.js")).href);
      await writeFile(path.join(staging, "bez-smartdns-config.py"), bezSmartDnsCompilerPython, "utf8");
    }
    if (current) {
      await rename(destination, previous);
      movedPrevious = true;
    }
    try {
      await rename(staging, destination);
    } catch (error) {
      if (movedPrevious) await rename(previous, destination);
      throw error;
    }
    if (movedPrevious) await rm(previous, { recursive: true, force: true });
    return { outDir: destination };
  } finally {
    await rm(staging, { recursive: true, force: true });
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    const result = await buildProject(parseBuildArgs(process.argv.slice(2)));
    console.log("Built " + result.outDir);
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}
