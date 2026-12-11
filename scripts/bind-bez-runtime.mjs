#!/usr/bin/env node
import { lstat, mkdir, readFile, readlink, realpath, rename, rm, symlink, writeFile } from "node:fs/promises";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { EXTERNAL_RUNTIME_PATHS, SMART_DNS_APPLY_LOCK_PATH, verifyRelease } from "./bez-release-lib.mjs";

const REQUIRED = [".env", "data", "logs", "vpn-testing/results", "vpn-testing/test-plan.json", SMART_DNS_APPLY_LOCK_PATH];
async function metadata(filename) {
  try { return await lstat(filename); } catch (error) { if (error.code === "ENOENT") return null; throw error; }
}

/** Bind current state into a new release without copying or mutating its source. */
export async function bindRuntime({ release, runtime, commit }) {
  if (!release || !runtime || !/^[0-9a-f]{40}$/.test(commit || "")) {
    throw new Error("Usage: bind-bez-runtime.mjs --release DIRECTORY --runtime DIRECTORY --commit FULL_COMMIT");
  }
  release = await realpath(release);
  runtime = await realpath(runtime);
  if (release === runtime || runtime.startsWith(release + path.sep)) {
    throw new Error("Runtime state must be outside the staged release");
  }
  // Receipts and rollback backups belong to this physical release. Only the
  // SmartDNS lock file is shared with the canonical runtime.
  const scratch = await metadata(path.join(release, ".tmp"));
  if (scratch && (!scratch.isDirectory() || scratch.isSymbolicLink())) {
    throw new Error("Release .tmp must remain a private directory");
  }
  const envFile = path.join(runtime, ".env");
  const manifest = await verifyRelease(release, { expectedCommit: commit, envFile });
  const receiptPath = path.join(release, ".tmp/runtime-bindings.json");
  const prior = await metadata(receiptPath);
  if (prior) {
    const receipt = JSON.parse(await readFile(receiptPath, "utf8"));
    if (receipt.sourceCommit !== commit || receipt.runtimeRoot !== runtime) throw new Error("Release already has different runtime bindings");
    for (const binding of receipt.bindings) {
      if (binding.target && await readlink(path.join(release, binding.path)) !== binding.target) {
        throw new Error("Runtime binding changed: " + binding.path);
      }
    }
    return { ...receipt, unchanged: true };
  }
  // Validate every source and target before the first staged mutation.
  const plan = [];
  for (const relative of EXTERNAL_RUNTIME_PATHS) {
    const target = path.join(runtime, relative);
    const destination = path.join(release, relative);
    const source = await metadata(target);
    if (!source) {
      if (REQUIRED.includes(relative)) throw new Error("Required runtime path is missing: " + relative);
      plan.push({ path: relative, target: null, destination, existed: false });
      continue;
    }
    if (relative === SMART_DNS_APPLY_LOCK_PATH && !source.isFile()) {
      throw new Error("SmartDNS apply lock must be a regular file: " + target);
    }
    const resolvedTarget = await realpath(target); // Reject broken source links.
    if (resolvedTarget === release || resolvedTarget.startsWith(release + path.sep)) {
      throw new Error("Runtime binding resolves inside the staged release: " + relative);
    }
    const existing = await metadata(destination);
    if (existing?.isSymbolicLink()) throw new Error("Staged runtime path is already linked: " + relative);
    plan.push({ path: relative, target, destination, existed: Boolean(existing) });
  }
  const backupRoot = path.join(release, ".tmp/runtime-bind-backups");
  await mkdir(backupRoot, { recursive: true, mode: 0o700 });
  const completed = [];
  try {
    for (const item of plan) {
      if (!item.target) continue;
      const backup = path.join(backupRoot, item.path);
      await mkdir(path.dirname(item.destination), { recursive: true });
      if (item.existed) {
        await mkdir(path.dirname(backup), { recursive: true });
        await rename(item.destination, backup);
      }
      const change = { ...item, backup, linked: false };
      completed.push(change);
      await symlink(item.target, item.destination);
      change.linked = true;
    }
    await verifyRelease(release, { expectedCommit: commit, envFile });
    const receipt = {
      schema: "bez.runtime.bindings.v1",
      sourceCommit: manifest.source.commit,
      releaseRoot: release,
      runtimeRoot: runtime,
      preparedAt: new Date().toISOString(),
      bindings: plan.map(({ path: relative, target }) => ({ path: relative, target })),
      preflight: { inventory: true, moduleGraph: true, actualEnvironment: true },
    };
    await writeFile(receiptPath, JSON.stringify(receipt, null, 2) + "\n", { mode: 0o600 });
    return receipt;
  } catch (error) {
    for (const item of completed.reverse()) {
      if (item.linked) await rm(item.destination);
      if (item.existed) await rename(item.backup, item.destination);
    }
    throw error;
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    const options = {};
    const names = { "--release": "release", "--runtime": "runtime", "--commit": "commit" };
    const args = process.argv.slice(2);
    for (let i = 0; i < args.length; i += 1) {
      const key = names[args[i]];
      if (!key || !args[i + 1]) throw new Error("Unknown or incomplete binding option");
      options[key] = args[++i];
    }
    const receipt = await bindRuntime(options);
    console.log(JSON.stringify({
      prepared: true, sourceCommit: receipt.sourceCommit,
      releaseRoot: receipt.releaseRoot,
      receipt: path.join(receipt.releaseRoot, ".tmp/runtime-bindings.json"),
      linkedPaths: receipt.bindings.filter((item) => item.target).length,
    }));
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}
