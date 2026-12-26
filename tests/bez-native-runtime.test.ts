import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, mkdir, writeFile, rm } from "node:fs/promises";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { createHash } from "node:crypto";
import Fastify from "fastify";
import { registerNativeRuntimeRoutes, nativeRuntimeArtifacts, nativeRuntimeArtifactFilename } from "../src/bez-native-runtime.js";

for (const platform of ["macos-arm64", "windows-x64"] as const) test(`native ${platform} release requires auth and verifies the whole immutable runtime`, async () => {
  const root = await mkdtemp(join(tmpdir(), "bez-native-release-"));
  const commit = "a".repeat(40);
  const release = join(root, platform, commit);
  await mkdir(release, {recursive: true});
  const artifacts: Record<string,{bytes:number;sha256:string}> = {};
  for (const name of nativeRuntimeArtifacts) {
    const bytes = Buffer.from("native fixture " + name);
    artifacts[name] = {bytes: bytes.length, sha256: createHash("sha256").update(bytes).digest("hex")};
    await writeFile(join(release, nativeRuntimeArtifactFilename(platform, name)), bytes);
  }
  const manifest = {schema:"bez.runtime.v1",sourceCommit:commit,version:"1.3.3",platform,artifacts};
  await writeFile(join(release, "runtime-manifest.json"), JSON.stringify(manifest));
  await writeFile(join(root, platform, "current.json"), JSON.stringify(manifest));
  const app = Fastify();
  registerNativeRuntimeRoutes(app, {root, authorize: async request => request.headers.authorization === "Bearer fixture"});
  const headers = {authorization: "Bearer fixture"};
  try {
    assert.equal((await app.inject(`/install/bez/runtime/${platform}/manifest.json`)).statusCode,401);
    const metadata = await app.inject({url:`/install/bez/runtime/${platform}/manifest.json`,headers});
    assert.equal(metadata.statusCode,200);assert.deepEqual(metadata.json(),manifest);
    const binary = await app.inject({url:`/install/bez/runtime/${platform}/${commit}/bez-tray`,headers});
    assert.equal(binary.statusCode,200);assert.equal(binary.body,"native fixture bez-tray");
    assert.equal(binary.headers["x-content-sha256"],artifacts["bez-tray"].sha256);
    await writeFile(join(release,nativeRuntimeArtifactFilename(platform,"bez-native-xray")),"corrupt");
    assert.equal((await app.inject({url:`/install/bez/runtime/${platform}/manifest.json`,headers})).statusCode,503);
    assert.equal((await app.inject({url:`/install/bez/runtime/${platform}/${commit}/bez`,headers})).statusCode,503);
  } finally { await app.close();await rm(root,{recursive:true,force:true}); }
});

test("a Mac that does not say its version gets 1.4.5 first", async () => {
  const root = await mkdtemp(join(tmpdir(), "bez-native-step-"));
  const publish = async (platform: "macos-arm64" | "windows-x64", version: string, commit: string, pointer: string) => {
    const release = join(root, platform, commit);
    await mkdir(release, {recursive: true});
    const artifacts = Object.fromEntries(await Promise.all(nativeRuntimeArtifacts.map(async name => {
      const bytes = Buffer.from(version + name);
      await writeFile(join(release, nativeRuntimeArtifactFilename(platform, name)), bytes);
      return [name, {bytes: bytes.length, sha256: createHash("sha256").update(bytes).digest("hex")}];
    })));
    const manifest = JSON.stringify({schema: "bez.runtime.v1", sourceCommit: commit, version, platform, artifacts});
    for (const file of [join(release, "runtime-manifest.json"), join(root, platform, pointer)]) await writeFile(file, manifest);
  };
  const app = Fastify();
  registerNativeRuntimeRoutes(app, {root, authorize: async () => true});
  const given = async (platform: string, query = "") => (await app.inject(`/install/bez/runtime/${platform}/manifest.json${query}`)).json().version;
  try {
    for (const platform of ["macos-arm64", "windows-x64"] as const) {
      await publish(platform, "1.5.0", "a".repeat(40), "current.json");
      assert.equal(await given(platform), "1.5.0");
      await publish(platform, "1.4.5", "b".repeat(40), "bridge.json");
      assert.equal(await given(platform, "?from=1.4.5"), "1.5.0");
    }
    assert.equal(await given("macos-arm64"), "1.4.5");
    assert.equal(await given("windows-x64"), "1.5.0");
  } finally { await app.close(); await rm(root, {recursive: true, force: true}); }
});

test("incomplete/runtime traversal inputs are not published", async () => {
  const root = await mkdtemp(join(tmpdir(),"bez-native-empty-"));
  const app=Fastify();registerNativeRuntimeRoutes(app,{root,authorize:async()=>true});
  try {
    assert.equal((await app.inject("/install/bez/runtime/macos-arm64/manifest.json")).statusCode,503);
    assert.equal((await app.inject("/install/bez/runtime/unknown/manifest.json")).statusCode,404);
    assert.equal((await app.inject("/install/bez/runtime/macos-arm64/"+"b".repeat(40)+"/config.json")).statusCode,404);
  } finally {await app.close();await rm(root,{recursive:true,force:true});}
});


test("Windows artifact filenames preserve native executable suffixes without changing manifest keys", () => {
  for (const name of nativeRuntimeArtifacts) {
    assert.equal(nativeRuntimeArtifactFilename("windows-x64", name), name + ".exe");
    assert.equal(nativeRuntimeArtifactFilename("windows-arm64", name), name + ".exe");
    assert.equal(nativeRuntimeArtifactFilename("macos-arm64", name), name);
  }
});
