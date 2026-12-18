import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { lstat, readFile, readdir, readlink, realpath } from "node:fs/promises";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { validateDesktopSourceProvenance, verifyDesktopInstallers } from "./desktop-installer-artifacts.mjs";

export const RELEASE_SCHEMA = "bez.release.v1";
export const SOURCE_REPOSITORY = "megamen32/vpn-panel";
export const MANIFEST_NAME = "bez-release.json";
export const SMART_DNS_APPLY_LOCK_PATH = ".tmp/smart-dns-apply.lock";

// These are existing runtime state or secret-backed generated outputs. They
// stay outside the immutable code inventory and must be bound explicitly when
// a release is activated. Staging never copies them from the running checkout.
export const EXTERNAL_RUNTIME_PATHS = [
  ".env",
  "data",
  "logs",
  SMART_DNS_APPLY_LOCK_PATH,
  "native-runtimes",
  "vpn-testing/results",
  "vpn-testing/test-plan.json",
  "deploy/vpn-fleet.json",
  "deploy/server-100/xray",
  "deploy/vpn2/xray",
  "deploy/server-44/sing-box",
  "deploy/server-88/xray",
  "deploy/vusa/xray",
  "deploy/smartdns/config.json",
];

function isExcluded(relative) {
  return relative === MANIFEST_NAME
    || [".git", ".tmp", ".test2git", "node_modules", ...EXTERNAL_RUNTIME_PATHS]
      .some((prefix) => relative === prefix || relative.startsWith(prefix + "/"));
}

export function sha256(bytes) {
  return createHash("sha256").update(bytes).digest("hex");
}

/** Hash code and packaged policy files; reject links outside the release. */
export async function collectArtifacts(root) {
  root = await realpath(root);
  const result = {};
  async function walk(directory, prefix = "") {
    const entries = await readdir(directory, { withFileTypes: true });
    for (const entry of entries.sort((a, b) => a.name.localeCompare(b.name))) {
      const relative = prefix ? prefix + "/" + entry.name : entry.name;
      if (isExcluded(relative)) continue;
      const filename = path.join(directory, entry.name);
      if (entry.isDirectory()) {
        await walk(filename, relative);
      } else {
        if (entry.isSymbolicLink()) {
          const target = await realpath(filename);
          const fromRoot = path.relative(root, target);
          if (fromRoot.startsWith("..") || path.isAbsolute(fromRoot) || !(await lstat(target)).isFile()) {
            throw new Error("Release artifact escapes its source tree: " + relative);
          }
        } else if (!entry.isFile()) {
          throw new Error("Unsupported release artifact: " + relative);
        }
        const bytes = await readFile(filename);
        result[relative] = { sha256: sha256(bytes), bytes: bytes.byteLength, ...(entry.isSymbolicLink() ? { linkTarget: await readlink(filename) } : {}) };
      }
    }
  }
  await walk(root);
  return result;
}

export async function compiledVersion(root) {
  const code = "const m=await import(" + JSON.stringify(pathToFileURL(path.join(root, "dist/bez-version.js")).href) + ");process.stdout.write(m.BEZ_CLIENT_VERSION)";
  const version = execFileSync(process.execPath, ["--input-type=module", "-e", code], {
    cwd: root, encoding: "utf8", timeout: 10_000, stdio: ["ignore", "pipe", "pipe"],
  }).trim();
  if (!/^\d+\.\d+\.\d+$/.test(version)) throw new Error("Invalid canonical BEZ_CLIENT_VERSION");
  return version;
}

/** Importing server.js validates its complete module graph without listening. */
export function preflightModules(root, { envFile } = {}) {
  const imports = [
    "dist/server.js",
    "dist/openai-lan-policy.js",
    "dist/macos-installer.js",
    "dist/windows-installer.js",
  ];
  const code = "for(const filename of " + JSON.stringify(imports) + "){await import(new URL(filename, " + JSON.stringify(pathToFileURL(root + path.sep).href) + "));}";
  const args = [...(envFile ? ["--env-file=" + path.resolve(envFile)] : []), "--input-type=module", "-e", code];
  try {
    execFileSync(process.execPath, args, {
      cwd: root, encoding: "utf8", timeout: 30_000,
      stdio: ["ignore", "pipe", "pipe"], maxBuffer: 1024 * 1024,
    });
  } catch (error) {
    // Do not dump runtime environment or arbitrary module output into receipts.
    const lastLine = String(error.stderr || "").split("\n").find((line) => /^(Error|SyntaxError|TypeError):/.test(line));
    throw new Error("Release module preflight failed" + (lastLine ? ": " + lastLine.slice(0, 300) : ""), { cause: error });
  }
}

export async function verifyRelease(root, { expectedCommit, envFile, importModules = true } = {}) {
  root = await realpath(root);
  const manifest = JSON.parse(await readFile(path.join(root, MANIFEST_NAME), "utf8"));
  if (manifest.schema !== RELEASE_SCHEMA || manifest.source?.repository !== SOURCE_REPOSITORY
      || !/^[0-9a-f]{40}$/.test(manifest.source?.commit || "")) {
    throw new Error("Invalid release source receipt");
  }
  if (expectedCommit && manifest.source.commit !== expectedCommit) throw new Error("Release source commit mismatch");
  if (manifest.desktopInstallerProvenance !== undefined) {
    validateDesktopSourceProvenance(manifest.desktopInstallerProvenance, manifest.source.commit);
    await verifyDesktopInstallers(path.join(root, "desktop-installers"), {
      commit: manifest.source.commit, version: manifest.version, publicSource: manifest.desktopInstallerProvenance,
    });
  }
  if (JSON.stringify(manifest.externalRuntimePaths) !== JSON.stringify(EXTERNAL_RUNTIME_PATHS)) {
    throw new Error("Release external runtime path contract mismatch");
  }
  const actual = await collectArtifacts(root);
  const expectedPaths = Object.keys(manifest.artifacts || {}).sort();
  const actualPaths = Object.keys(actual).sort();
  if (JSON.stringify(expectedPaths) !== JSON.stringify(actualPaths)) throw new Error("Release artifact inventory mismatch");
  for (const filename of expectedPaths) {
    if (actual[filename].sha256 !== manifest.artifacts[filename].sha256
        || actual[filename].bytes !== manifest.artifacts[filename].bytes
        || actual[filename].linkTarget !== manifest.artifacts[filename].linkTarget) {
      throw new Error("Release artifact mismatch: " + filename);
    }
  }
  for (const filename of expectedPaths.filter((name) => name.startsWith("deploy/") && name.endsWith(".json"))) {
    try { JSON.parse(await readFile(path.join(root, filename), "utf8")); }
    catch { throw new Error("Invalid packaged JSON: " + filename); }
  }
  if (await compiledVersion(root) !== manifest.version) throw new Error("Release version differs from compiled canonical version");
  if (importModules) preflightModules(root, { envFile });
  return manifest;
}
