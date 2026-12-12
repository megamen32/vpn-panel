import test from "node:test";
import assert from "node:assert/strict";
import {mkdtemp, writeFile, rm} from "node:fs/promises";
import {tmpdir} from "node:os";
import path from "node:path";
import {createHash} from "node:crypto";
import {artifactFilename, components, rustTarget, verifyRuntimeFiles} from "../scripts/build-native-runtime.mjs";

test("Windows uses the same four native components with executable filesystem names", () => {
  assert.deepEqual(components, ["bez", "bez-tray", "bez-native-xray", "bez-native-dns"]);
  assert.equal(artifactFilename("windows-x64", "bez"), "bez.exe");
  assert.equal(artifactFilename("macos-arm64", "bez"), "bez");
  assert.throws(() => artifactFilename("windows-x64", "../config"));
  assert.equal(rustTarget("windows-x64"), "x86_64-pc-windows-msvc");
  assert.equal(rustTarget("windows-x64", "x86_64-pc-windows-gnu"), "x86_64-pc-windows-gnu");
  assert.throws(() => rustTarget("windows-x64", "aarch64-apple-darwin"));
});

test("packaging verifies all native bytes and exact release identity before embedding", async () => {
  const directory = await mkdtemp(path.join(tmpdir(), "bez-native-bundle-"));
  const commit = "a".repeat(40), platform = "windows-x64", version = "1.4.1";
  const artifacts: Record<string, {sha256: string; bytes: number}> = {};
  for (const name of components) {
    const bytes = Buffer.from("native fixture " + name);
    await writeFile(path.join(directory, name + ".exe"), bytes);
    artifacts[name] = {sha256: createHash("sha256").update(bytes).digest("hex"), bytes: bytes.length};
  }
  const manifest = {schema: "bez.runtime.v1", sourceCommit: commit, platform, version, artifacts};
  const metadata = path.join(directory, "runtime-manifest.json");
  await writeFile(metadata, JSON.stringify(manifest));
  try {
    assert.deepEqual(await verifyRuntimeFiles(directory, {commit, platform, version}), manifest);
    await assert.rejects(verifyRuntimeFiles(directory, {commit: "b".repeat(40), platform, version}), /identity/);
    await assert.rejects(verifyRuntimeFiles(directory, {commit, platform: "macos-arm64", version}), /identity/);
    await writeFile(metadata, JSON.stringify({...manifest, artifacts: {...artifacts, config: artifacts.bez}}));
    await assert.rejects(verifyRuntimeFiles(directory), /contract/);
    await writeFile(metadata, JSON.stringify(manifest));
    await writeFile(path.join(directory, "bez-native-dns.exe"), "corrupt");
    await assert.rejects(verifyRuntimeFiles(directory), /artifact verification/);
  } finally { await rm(directory, {recursive: true, force: true}); }
});
