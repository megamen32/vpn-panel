#!/usr/bin/env node
/**
 * Render the legacy Bez repository as a distribution-only facade.
 * The canonical release manifest is the only source of version/source identity.
 * Personal installers, tokens, server configuration and arbitrary manifest fields
 * are deliberately never copied into this output.
 */
import { readFile, readdir, mkdir, writeFile, rename, lstat } from "node:fs/promises";
import { resolve, dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const DEFAULT_CONFIG_DIR = resolve(dirname(fileURLToPath(import.meta.url)), "../deploy/bez-distribution");
const OUTPUT_FILES = ["LICENSE", "README.md", "distribution.json"];

export async function renderBezDistribution(release, configDir = DEFAULT_CONFIG_DIR) {
  const config = JSON.parse(await readFile(join(configDir, "config.json"), "utf8"));
  if (config.schema !== "bez.distribution.config.v1" ||
      config.repository !== "megamen32/bez" ||
      config.canonicalRepository !== "megamen32/vpn-panel" ||
      config.panelBaseUrl !== "https://vpn.example.com") {
    throw new Error("Invalid canonical distribution configuration");
  }
  if (release?.schema !== "bez.release.v1" ||
      release?.source?.repository !== config.canonicalRepository ||
      !/^[0-9a-f]{40}$/i.test(release?.source?.commit ?? "") ||
      !/^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$/.test(release?.version ?? "")) {
    throw new Error("Expected a bez.release.v1 manifest with canonical source commit and version");
  }
  const commit = release.source.commit.toLowerCase();
  const sourceRepoUrl = "https://github.com/" + config.canonicalRepository;
  const sourceCommitUrl = sourceRepoUrl + "/commit/" + commit;
  const loginUrl = config.panelBaseUrl + "/login";
  const accountUrl = config.panelBaseUrl + "/account";
  const legacyReleasesUrl = "https://github.com/" + config.repository + "/releases";
  const substitutions = {
    VERSION: release.version,
    SOURCE_REPO_URL: sourceRepoUrl,
    SOURCE_COMMIT_URL: sourceCommitUrl,
    SHORT_COMMIT: commit.slice(0, 12),
    LOGIN_URL: loginUrl,
    ACCOUNT_URL: accountUrl,
    LEGACY_RELEASES_URL: legacyReleasesUrl,
  };
  const template = await readFile(join(configDir, "README.md.tmpl"), "utf8");
  const readme = template.replace(/\{\{([A-Z_]+)\}\}/g, (_, name) => {
    if (!Object.hasOwn(substitutions, name)) throw new Error("Unknown distribution template placeholder");
    return substitutions[name];
  });
  const manifest = {
    schema: "bez.distribution.v1",
    mode: "panel",
    version: release.version,
    source: { repository: config.canonicalRepository, commit, url: sourceCommitUrl },
    panel: { login: loginUrl, account: accountUrl },
    installers: {
      macos: { url: config.panelBaseUrl + "/install/bez", requiresPersonalToken: true },
      windows: { url: config.panelBaseUrl + "/install/bez-windows", requiresPersonalToken: true },
    },
    legacy: { releases: legacyReleasesUrl, status: "historical", standaloneWebUi: false },
  };
  return {
    "LICENSE": await readFile(join(configDir, "LICENSE"), "utf8"),
    "README.md": readme,
    "distribution.json": JSON.stringify(manifest, null, 2) + "\n",
  };
}

async function existingFiles(directory, prefix = "") {
  const files = [];
  let entries;
  try { entries = await readdir(directory, { withFileTypes: true }); }
  catch (error) { if (error.code === "ENOENT") return files; throw error; }
  for (const entry of entries) {
    if (!prefix && entry.name === ".git") continue;
    const relative = prefix ? prefix + "/" + entry.name : entry.name;
    if (entry.isSymbolicLink()) throw new Error("Distribution must not contain symlinks: " + relative);
    if (entry.isDirectory()) {
      const nested = await existingFiles(join(directory, entry.name), relative);
      if (nested.length === 0) files.push(relative + "/");
      else files.push(...nested);
    } else files.push(relative);
  }
  return files;
}

export async function checkDistributionDirectory(directory, files) {
  const existing = await existingFiles(directory);
  const extra = existing.filter(path => !OUTPUT_FILES.includes(path));
  if (extra.length) throw new Error("Distribution-only repository contains unsupported files: " + extra.join(", "));
  for (const name of OUTPUT_FILES) {
    let actual;
    try { actual = await readFile(join(directory, name), "utf8"); }
    catch (error) { if (error.code === "ENOENT") throw new Error("Missing generated distribution file: " + name); throw error; }
    if (actual !== files[name]) throw new Error("Generated distribution file is stale: " + name);
  }
}

export async function writeDistributionDirectory(directory, files) {
  const existing = await existingFiles(directory);
  const extra = existing.filter(path => !OUTPUT_FILES.includes(path));
  if (extra.length) throw new Error("Remove independent legacy files before generating distribution: " + extra.join(", "));
  await mkdir(directory, { recursive: true });
  for (const name of OUTPUT_FILES) {
    const path = join(directory, name);
    try {
      const info = await lstat(path);
      if (!info.isFile()) throw new Error("Distribution output is not a regular file: " + name);
    } catch (error) { if (error.code !== "ENOENT") throw error; }
    const temporary = path + ".pending-" + process.pid;
    await writeFile(temporary, files[name], { mode: 0o644 });
    await rename(temporary, path);
  }
  await checkDistributionDirectory(directory, files);
}

async function main(args) {
  let releasePath, outputDir, check = false;
  for (let i = 0; i < args.length; i++) {
    if (args[i] === "--check") check = true;
    else if (args[i] === "--release" && args[i + 1]) releasePath = args[++i];
    else if (args[i] === "--out" && args[i + 1]) outputDir = args[++i];
    else throw new Error("Usage: render-bez-distribution.mjs --release release.json --out directory [--check]");
  }
  if (!releasePath || !outputDir) throw new Error("Both --release and --out are required");
  const release = JSON.parse(await readFile(resolve(releasePath), "utf8"));
  const files = await renderBezDistribution(release);
  if (check) await checkDistributionDirectory(resolve(outputDir), files);
  else await writeDistributionDirectory(resolve(outputDir), files);
  console.log(JSON.stringify({ mode: check ? "checked" : "rendered", version: release.version, sourceCommit: release.source.commit, files: OUTPUT_FILES }));
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main(process.argv.slice(2)).catch(error => { console.error(error.message); process.exitCode = 1; });
}
