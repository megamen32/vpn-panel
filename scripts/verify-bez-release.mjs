#!/usr/bin/env node
import { verifyRelease } from "./bez-release-lib.mjs";

try {
  const options = {};
  let root;
  const names = { "--commit": "expectedCommit", "--env-file": "envFile" };
  const args = process.argv.slice(2);
  for (let i = 0; i < args.length; i += 1) {
    if (args[i] === "--release" && args[i + 1]) root = args[++i];
    else if (names[args[i]] && args[i + 1]) options[names[args[i]]] = args[++i];
    else throw new Error("Usage: verify-bez-release.mjs --release DIRECTORY [--commit COMMIT] [--env-file FILE]");
  }
  if (!root) throw new Error("--release DIRECTORY is required");
  const manifest = await verifyRelease(root, options);
  console.log(JSON.stringify({ verified: true, commit: manifest.source.commit, version: manifest.version, artifacts: Object.keys(manifest.artifacts).length }));
} catch (error) {
  console.error(error.message);
  process.exitCode = 1;
}
