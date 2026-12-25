#!/usr/bin/env node
import { execFileSync } from "node:child_process";
import { chmod, mkdir, mkdtemp, realpath, rename, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { projectRoot } from "./build.mjs";
import { copyDesktopInstallers, installerPlatforms } from "./desktop-installer-artifacts.mjs";
import {
  collectArtifacts, compiledVersion, EXTERNAL_RUNTIME_PATHS, MANIFEST_NAME,
  preflightModules, RELEASE_SCHEMA, SOURCE_REPOSITORY, verifyRelease,
} from "./bez-release-lib.mjs";

export async function stageRelease({ commit, out, root = projectRoot, envFile, installers, publicExport, installerPlatforms: platformList }) {
  if (!commit || !out) throw new Error("Usage: stage-bez-release.mjs --commit COMMIT --out DIRECTORY [--env-file FILE] [--installers DIR [--installer-platforms LIST] [--public-export DIR]]");
  if (publicExport && !installers) throw new Error("--public-export requires --installers");
  if (platformList !== undefined && !installers) throw new Error("--installer-platforms requires --installers");
  const selectedPlatforms = installerPlatforms(platformList);
  root = path.resolve(root);
  out = path.resolve(root, out);
  // Only an immutable object ID is accepted, never a moving branch or dirty tree.
  if (!/^[0-9a-f]{40}$/.test(commit)) throw new Error("Provide the full 40-character source commit");
  const resolved = execFileSync("git", ["rev-parse", "--verify", commit + "^{commit}"], { cwd: root, encoding: "utf8" }).trim();
  if (resolved !== commit) throw new Error("Release source commit resolution mismatch");
  await mkdir(path.dirname(out), { recursive: true });
  const stage = await mkdtemp(path.join(path.dirname(out), ".bez-release-"));
  await chmod(stage, 0o700);
  const archive = stage + ".tar";
  let published = false;
  try {
    execFileSync("git", ["archive", "--format=tar", "--output=" + archive, commit], { cwd: root, stdio: ["ignore", "pipe", "pipe"] });
    execFileSync("tar", ["-xf", archive, "-C", stage], { stdio: ["ignore", "pipe", "pipe"] });
    await rm(archive);
    let publicSource;
    if (publicExport) {
      const sourceRoot=await realpath(root),scratchRoot=await realpath(tmpdir());
      const relative=path.relative(sourceRoot,scratchRoot);
      if(!relative||(!relative.startsWith(".."+path.sep)&&relative!==".."&&!path.isAbsolute(relative))) {
        throw new Error("Set TMPDIR outside the canonical checkout for public source provenance");
      }
      const proofScratch=await mkdtemp(path.join(scratchRoot,"bez-desktop-provenance-"));
      try {
        await chmod(proofScratch,0o700);
        publicSource = JSON.parse(execFileSync("python3", [path.join(stage, "scripts/verify-desktop-source-provenance.py"),
          "--source", root, "--commit", commit, "--public-export", path.resolve(publicExport), "--scratch", proofScratch], {
          encoding: "utf8", timeout: 240_000, maxBuffer: 1024 * 1024,
        }));
      } finally { await rm(proofScratch,{recursive:true,force:true}); }
    }
    // Keep runtime dependencies pinned to this archive's own lockfile.
    execFileSync("npm", ["ci", "--ignore-scripts", "--no-audit", "--no-fund"], {
      cwd: stage, stdio: ["ignore", "pipe", "pipe"], timeout: 180_000, maxBuffer: 8 * 1024 * 1024,
    });
    execFileSync(process.execPath, [path.join(stage, "scripts/build.mjs")], {
      cwd: stage, stdio: ["ignore", "pipe", "pipe"], timeout: 120_000, maxBuffer: 8 * 1024 * 1024,
    });
    const version = await compiledVersion(stage);
    preflightModules(stage, { envFile });
    if (installers) await copyDesktopInstallers(installers,stage,{commit,version,publicSource,platforms:selectedPlatforms});
    const manifest = {
      schema: RELEASE_SCHEMA,
      source: { repository: SOURCE_REPOSITORY, commit },
      version,
      artifacts: await collectArtifacts(stage),
      externalRuntimePaths: EXTERNAL_RUNTIME_PATHS,
      ...(publicSource ? { desktopInstallerProvenance: publicSource } : {}),
    };
    await writeFile(path.join(stage, MANIFEST_NAME), JSON.stringify(manifest, null, 2) + "\n", { mode: 0o600 });
    await verifyRelease(stage, { expectedCommit: commit, envFile });
    // mkdir is an exclusive destination reservation; a prior release is never replaced.
    await mkdir(out);
    try { await rename(stage, out); } catch (error) { await rm(out, { recursive: true, force: true }); throw error; }
    published = true;
    return { path: out, commit, version, artifacts: Object.keys(manifest.artifacts).length };
  } finally {
    await rm(archive, { force: true });
    if (!published) await rm(stage, { recursive: true, force: true });
  }
}

function stageNativePanelCli(args) {
  const values = new Map();
  const names = new Set(["--commit", "--out", "--cargo-target", "--profile"]);
  for (let i = 0; i < args.length; i += 2) {
    const key = args[i], value = args[i + 1];
    if (!names.has(key) || !value || value.startsWith("--") || values.has(key)) {
      throw new Error("Unknown, duplicate or incomplete native panel option");
    }
    values.set(key, value);
  }
  const commit = values.get("--commit"), out = values.get("--out"), target = values.get("--cargo-target");
  if (!commit || !out || !target) {
    throw new Error("--native-panel requires --commit, --out and --cargo-target");
  }
  const directory = execFileSync(path.join(projectRoot, "scripts/stage-native-panel.sh"),
    [commit, out, target, values.get("--profile") ?? "release"],
    { cwd: projectRoot, encoding: "utf8", stdio: ["ignore", "pipe", "inherit"] }).trim();
  return { kind: "native-panel-stage", commit, path: directory };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    const options = {};
    const names = { "--commit": "commit", "--out": "out", "--env-file": "envFile", "--installers": "installers", "--public-export": "publicExport", "--installer-platforms": "installerPlatforms" };
    const args = process.argv.slice(2);
    if (args[0] === "--native-panel") {
      console.log(JSON.stringify(stageNativePanelCli(args.slice(1))));
    } else {
      for (let i = 0; i < args.length; i += 1) {
        const name = names[args[i]];
        if (!name || !args[i + 1]) throw new Error("Unknown or incomplete release option");
        options[name] = args[++i];
      }
      console.log(JSON.stringify(await stageRelease(options)));
    }
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}
