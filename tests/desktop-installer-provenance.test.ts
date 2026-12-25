import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtemp, mkdir, readFile, rm, symlink, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { copyDesktopInstallers, requireUpdateKey } from "../scripts/desktop-installer-artifacts.mjs";
import { collectArtifacts, EXTERNAL_RUNTIME_PATHS, verifyRelease } from "../scripts/bez-release-lib.mjs";

const canonicalCommit = "a".repeat(40), publicCommit = "b".repeat(40), version = "1.4.1";
const proof = {
  schema: "bez.desktop.source-provenance.v1",
  canonicalRepository: "megamen32/vpn-panel", canonicalCommit,
  publicRepository: "megamen32/vpn-panel", publicCommit, publicTree: "c".repeat(40),
  exportTreeSha256: "d".repeat(64), exportReceiptSha256: "e".repeat(64),
  validationReceiptSha256: "f".repeat(64), publicationReceiptSha256: "1".repeat(64),
};

async function fixture(t) {
  const root = await mkdtemp(path.join(os.tmpdir(), "bez-installer-provenance-"));
  t.after(() => rm(root, { recursive: true, force: true }));
  const source = path.join(root, "packages"), destination = path.join(root, "release");
  await mkdir(path.join(source, version), { recursive: true });
  const receipts = [];
  for (const platform of ["macos-arm64", "macos-x64", "windows-arm64", "windows-x64"]) {
    const file = `Bez-${version}-${platform}.${platform.startsWith("macos") ? "pkg" : "exe"}`;
    const bytes = Buffer.from(`owned fixture ${platform}`);
    const receipt = { schema: "bez.desktop.installer.v1", platform, version, file,
      sourceCommit: platform.startsWith("windows") ? publicCommit : canonicalCommit,
      size: bytes.length, sha256: createHash("sha256").update(bytes).digest("hex"), signing: "unsigned" };
    await writeFile(path.join(source, version, file), bytes);
    await writeFile(path.join(source, version, file + ".json"), JSON.stringify(receipt));
    receipts.push(receipt);
  }
  return { root, source, destination, receipts };
}

test("audited public Windows and canonical private Mac packages retain their actual source identities", async t => {
  const f = await fixture(t);
  const platforms = await copyDesktopInstallers(f.source, f.destination, { commit: canonicalCommit, version, publicSource: proof });
  assert.equal(platforms.length, 4);
  for (const receipt of f.receipts) {
    assert.deepEqual(JSON.parse(await readFile(path.join(f.destination, "desktop-installers", version, receipt.file + ".json"), "utf8")), receipt);
  }
});

test("mixed-source packages need explicit matching provenance and still require all four verified artifacts", async t => {
  const f = await fixture(t);
  await assert.rejects(copyDesktopInstallers(f.source, f.destination, { commit: canonicalCommit, version }), /source receipt mismatch/);
  await assert.rejects(copyDesktopInstallers(f.source, f.destination, { commit: canonicalCommit, version,
    publicSource: { ...proof, canonicalCommit: "2".repeat(40) } }), /provenance/);
  await assert.rejects(copyDesktopInstallers(f.source, f.destination, { commit: canonicalCommit, version,
    publicSource: { ...proof, publicCommit: "3".repeat(40) } }), /source receipt mismatch/);
  const removed = f.receipts[0];
  await rm(path.join(f.source, version, removed.file + ".json"));
  await assert.rejects(copyDesktopInstallers(f.source, f.destination, { commit: canonicalCommit, version, publicSource: proof }), /All desktop/);
  await writeFile(path.join(f.source, version, removed.file + ".json"), JSON.stringify(removed));
  await writeFile(path.join(f.source, version, removed.file), "modified package");
  await assert.rejects(copyDesktopInstallers(f.source, f.destination, { commit: canonicalCommit, version, publicSource: proof }), /hash mismatch/);
});

// Protects: people never get a client that cannot take the next version.
test("a build of a test and a version without an update key are refused", async t => {
  const f = await fixture(t), receipt = f.receipts[0];
  await writeFile(path.join(f.source, version, receipt.file + ".json"), JSON.stringify({ ...receipt, testBuild: true }));
  await assert.rejects(copyDesktopInstallers(f.source, f.destination, { commit: canonicalCommit, version, publicSource: proof }), /not for people/);
  const assets = path.join(f.root, "rust/bez-autoheal/assets"), keys = path.join(assets, "release-keys.txt");
  await mkdir(assets, { recursive: true });
  await writeFile(keys, "# no key yet\n");
  await requireUpdateKey(f.root, "1.4.5");
  await assert.rejects(requireUpdateKey(f.root, "1.5.0"), /No update key/);
  await writeFile(keys, "# of 1.5\n" + "0a".repeat(32) + " # main\n");
  await requireUpdateKey(f.root, "1.5.0");
});

test("release re-verification binds stored provenance to the exact package receipts", async t => {
  const f = await fixture(t);
  await copyDesktopInstallers(f.source, f.destination, { commit: canonicalCommit, version, publicSource: proof });
  await mkdir(path.join(f.destination, "dist"));
  await writeFile(path.join(f.destination, "package.json"), '{"type":"module"}');
  await writeFile(path.join(f.destination, "dist/bez-version.js"), `export const BEZ_CLIENT_VERSION=${JSON.stringify(version)};\n`);
  const release = { schema: "bez.release.v1", source: { repository: proof.canonicalRepository, commit: canonicalCommit },
    version, artifacts: await collectArtifacts(f.destination), externalRuntimePaths: EXTERNAL_RUNTIME_PATHS,
    desktopInstallerProvenance: { ...proof } };
  const receipt = path.join(f.destination, "bez-release.json");
  await writeFile(receipt, JSON.stringify(release));
  const verified = await verifyRelease(f.destination, { expectedCommit: canonicalCommit, importModules: false });
  assert.equal(verified.desktopInstallerProvenance.publicCommit, publicCommit);
  release.desktopInstallerProvenance.publicCommit = "2".repeat(40);
  await writeFile(receipt, JSON.stringify(release));
  await assert.rejects(verifyRelease(f.destination, { expectedCommit: canonicalCommit, importModules: false }), /source receipt mismatch/);
});

test("installer admission refuses symlink, FIFO and oversized metadata before copying", { skip: process.platform === "win32" }, async t => {
  const f = await fixture(t);
  const receipt = path.join(f.source, version, f.receipts[0].file + ".json");
  const saved = await readFile(receipt);
  await rm(receipt);
  await symlink(path.join(f.source, version, f.receipts[1].file + ".json"), receipt);
  await assert.rejects(copyDesktopInstallers(f.source, f.destination, { commit: canonicalCommit, version, publicSource: proof }), /ELOOP|regular/);
  await rm(receipt);
  execFileSync("mkfifo", [receipt]);
  await assert.rejects(copyDesktopInstallers(f.source, f.destination, { commit: canonicalCommit, version, publicSource: proof }), /regular/);
  await rm(receipt);
  await writeFile(receipt, Buffer.alloc(8193));
  await assert.rejects(copyDesktopInstallers(f.source, f.destination, { commit: canonicalCommit, version, publicSource: proof }), /regular/);
  await writeFile(receipt, saved);
  await copyDesktopInstallers(f.source, f.destination, { commit: canonicalCommit, version, publicSource: proof });
});

test("public installer provenance is bound to real Git objects and the canonical exporter", { timeout: 60000 }, () => {
  execFileSync("python3", ["-B", "tests/test_desktop_source_provenance.py"], {
    cwd: fileURLToPath(new URL("../", import.meta.url)), stdio: "pipe", timeout: 55000,
  });
});
