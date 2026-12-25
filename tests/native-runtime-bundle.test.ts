import test from "node:test";
import assert from "node:assert/strict";
import {mkdtemp, writeFile, rm} from "node:fs/promises";
import {tmpdir} from "node:os";
import path from "node:path";
import {createHash} from "node:crypto";
import {readFile, readdir} from "node:fs/promises";
import {agentOnlyCore, artifactFilename, components, pinnedRootArtifacts, rootComponents, rootInputs, rustTarget, verifyRuntimeFiles} from "../scripts/build-native-runtime.mjs";

test("Windows uses the same four native components with executable filesystem names", () => {
  assert.deepEqual(components, ["bez", "bez-tray", "bez-native-xray", "bez-native-dns"]);
  assert.equal(artifactFilename("windows-x64", "bez"), "bezvpn.exe");
  assert.equal(artifactFilename("macos-arm64", "bez"), "bezvpn");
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
    await writeFile(path.join(directory, artifactFilename(platform, name)), bytes);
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
    await writeFile(path.join(directory, "bezvpn-dns.exe"), "corrupt");
    await assert.rejects(verifyRuntimeFiles(directory), /artifact verification/);
  } finally { await rm(directory, {recursive: true, force: true}); }
});

async function packagedFixture(platform: string, commit: string) {
  const directory = await mkdtemp(path.join(tmpdir(), "bez-root-package-"));
  const entries = await Promise.all(components.map(async (name) => {
    const bytes = Buffer.from("packaged " + name);
    await writeFile(path.join(directory, artifactFilename(platform, name)), bytes);
    return [name, {sha256: createHash("sha256").update(bytes).digest("hex"), bytes: bytes.length}] as const;
  }));
  const manifest = {schema: "bez.runtime.v1", sourceCommit: commit, platform, version: "1.4.1", artifacts: Object.fromEntries(entries)};
  await writeFile(path.join(directory, "runtime-manifest.json"), JSON.stringify(manifest));
  return {directory, manifest};
}

test("a release reuses the packaged root executables while their sources are unchanged", async () => {
  const platform = "macos-arm64", packaged = "a".repeat(40), commit = "b".repeat(40);
  const {directory, manifest} = await packagedFixture(platform, packaged);
  const asked: string[][] = [];
  const unchanged = async (_root: string, from: string, to: string, paths: string[]) => { asked.push([from, to, ...paths]); return ""; };
  try {
    const pinned = await pinnedRootArtifacts({commit, platform, from: directory, diff: unchanged});
    assert.deepEqual(Object.keys(pinned), rootComponents);
    for (const name of rootComponents) {
      assert.equal(pinned[name].file, path.join(directory, artifactFilename(platform, name)));
      assert.equal(pinned[name].sha256, manifest.artifacts[name].sha256);
    }
    assert.deepEqual(asked, [[packaged, commit, ...rootInputs]]);
    assert.ok(rootInputs.includes("rust/bez-autoheal/crates/bez-agent/build.rs"), "root reuse must account for build-script changes");
    const changed = async () => "rust/bez-autoheal/crates/bez-agent/src/bin/native_dns/macos.rs\n";
    await assert.rejects(pinnedRootArtifacts({commit, platform, from: directory, diff: changed}), /Root components changed/);
    await assert.rejects(pinnedRootArtifacts({commit, platform: "macos-x64", from: directory, diff: unchanged}), /identity/);
    await writeFile(path.join(directory, "bezvpn-engine"), "tampered");
    await assert.rejects(pinnedRootArtifacts({commit, platform, from: directory, diff: unchanged}), /artifact verification/);
  } finally { await rm(directory, {recursive: true, force: true}); }
});

test("root executables are not built from the parts of bez-platform left out of the root inputs", async () => {
  const workspace = "rust/bez-autoheal/crates";
  const sources = async (directory: string): Promise<string[]> => (await readdir(directory, {recursive: true}))
    .filter((name) => name.endsWith(".rs")).map((name) => path.join(directory, name));
  const roots = [
    `${workspace}/bez-agent/src/bin/bez-native-xray.rs`, `${workspace}/bez-agent/src/bin/bez-native-dns.rs`,
    ...await sources(`${workspace}/bez-agent/src/bin/native_xray`), ...await sources(`${workspace}/bez-agent/src/bin/native_dns`),
    ...(await sources(`${workspace}/bez-platform/src`)).filter((file) => !file.includes(`${path.sep}ui${path.sep}`) && !file.endsWith(`${path.sep}lib.rs`)),
  ];
  const offenders = (await Promise.all(roots.map(async (file) => [file, await readFile(file, "utf8")] as const)))
    .filter(([, text]) => /\b(crate|bez_platform)::(ui|dashboard|tray)\b/.test(text)).map(([file]) => file);
  assert.deepEqual(offenders, []);
});

test("root reuse accounts for every crate linked into the privileged programs", async () => {
  const crates = "rust/bez-autoheal/crates";
  const reached = async (name: string, seen: string[] = []): Promise<string[]> => {
    if (seen.includes(name)) return seen;
    const manifest = await readFile(path.join(crates, name, "Cargo.toml"), "utf8");
    const linked = manifest.split("[dev-dependencies]")[0]!;
    let all = [...seen, name];
    for (const [, next] of linked.matchAll(/path = "\.\.\/([\w-]+)"/g)) all = await reached(next!, all);
    return all;
  };
  for (const name of await reached("bez-platform")) {
    assert.ok(rootInputs.some(input => input === `${crates}/${name}` || input === `${crates}/${name}/src/lib.rs`), `${name} is not watched`);
  }
  // The excluded modules stay excluded only while nothing privileged uses them.
  const core = path.join(crates, "bez-core/src");
  const shared = (await readdir(core, {recursive: true})).filter(name => name.endsWith(".rs") && name !== "lib.rs" && !agentOnlyCore.includes(name.replace(/(_tests)?\.rs$/, "")));
  const used = new RegExp(`(crate|bez_core)::(${agentOnlyCore.join("|")})\\b`);
  for (const name of shared) assert.doesNotMatch(await readFile(path.join(core, name), "utf8"), used, name);
  const adapters = await readdir(path.join(crates, "bez-platform/src/adapters"), {recursive: true});
  for (const name of adapters.filter(name => name.endsWith(".rs"))) {
    assert.doesNotMatch(await readFile(path.join(crates, "bez-platform/src/adapters", name), "utf8"), used, name);
  }
});
