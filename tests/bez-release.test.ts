import assert from "node:assert/strict";
import { lstat, mkdir, mkdtemp, readFile, realpath, rename, rm, stat, symlink, writeFile } from "node:fs/promises";
import path from "node:path";
import test from "node:test";
import { spawn, spawnSync } from "node:child_process";
import { bindRuntime } from "../scripts/bind-bez-runtime.mjs";
import { buildProject, parseBuildArgs } from "../scripts/build.mjs";
import {
  collectArtifacts, EXTERNAL_RUNTIME_PATHS, MANIFEST_NAME, RELEASE_SCHEMA,
  SOURCE_REPOSITORY, verifyRelease,
} from "../scripts/bez-release-lib.mjs";

const root = path.resolve(new URL("..", import.meta.url).pathname);

test("build forwards outDir to TypeScript and Python assets and preserves the last build on failure", async (t) => {
  await mkdir(path.join(root, ".tmp"), { recursive: true });
  const fixture = await mkdtemp(path.join(root, ".tmp/bez-build-test-"));
  t.after(() => rm(fixture, { recursive: true, force: true }));
  await mkdir(path.join(fixture, "src"));
  await symlink(path.join(root, "node_modules"), path.join(fixture, "node_modules"));
  await writeFile(path.join(fixture, "package.json"), '{"type":"module"}');
  await writeFile(path.join(fixture, "tsconfig.json"), JSON.stringify({
    compilerOptions: { target: "ES2022", module: "NodeNext", moduleResolution: "NodeNext", strict: true, skipLibCheck: true, rootDir: "src", outDir: "dist" },
    include: ["src/**/*.ts"],
  }));
  await writeFile(path.join(fixture, "src/value.ts"), 'export const value: string = "current";\n');
  await writeFile(path.join(fixture, "src/route_health_core.py"), 'VALUE = "shared-core"\n');
  const output = path.join(fixture, ".tmp/build output");
  const options = parseBuildArgs(["--outDir", output]);
  await buildProject({ root: fixture, ...options });
  const compiled = await readFile(path.join(output, "value.js"), "utf8");
  assert.match(compiled, /current/);
  assert.equal(await readFile(path.join(output, "route_health_core.py"), "utf8"), 'VALUE = "shared-core"\n');
  await assert.rejects(readFile(path.join(fixture, "dist/value.js")), { code: "ENOENT" });
  await writeFile(path.join(fixture, "src/value.ts"), "export const value: string = 123;\n");
  await assert.rejects(buildProject({ root: fixture, ...options }), /TypeScript build failed/);
  assert.equal(await readFile(path.join(output, "value.js"), "utf8"), compiled);
  assert.throws(() => parseBuildArgs(["--invalid"]), /Usage/);
  await assert.rejects(buildProject({ root: fixture, outDir: "src" }), /Build output/);
  await symlink(fixture, path.join(fixture, ".tmp/alias"));
  await assert.rejects(buildProject({ root: fixture, outDir: ".tmp/alias/src" }), /Build output parent/);
  assert.equal(await readFile(path.join(fixture, "src/value.ts"), "utf8"), "export const value: string = 123;\n");
});

test("release verifies source, version and inventory and rejects a stale module-policy pair before activation", async (t) => {
  await mkdir(path.join(root, ".tmp"), { recursive: true });
  const fixture = await mkdtemp(path.join(root, ".tmp/bez-release-test-"));
  t.after(() => rm(fixture, { recursive: true, force: true }));
  await mkdir(path.join(fixture, "dist"));
  await mkdir(path.join(fixture, "deploy"));
  await writeFile(path.join(fixture, "package.json"), '{"type":"module"}');
  await writeFile(path.join(fixture, "dist/bez-version.js"), 'export const BEZ_CLIENT_VERSION = "1.2.0";\n');
  await writeFile(path.join(fixture, "deploy/policy.json"), '{"preferredCountry":"auto"}\n');
  await writeFile(path.join(fixture, "dist/openai-lan-policy.js"),
    'import {readFileSync} from "node:fs"; const p=JSON.parse(readFileSync(new URL("../deploy/policy.json",import.meta.url),"utf8")); if(p.preferredCountry!=="auto") throw new Error("invalid canonical policy");\n');
  await writeFile(path.join(fixture, "dist/macos-installer.js"), "export {};\n");
  await writeFile(path.join(fixture, "dist/windows-installer.js"), "export {};\n");
  const commit = "a".repeat(40);
  const receipt = async () => {
    const manifest = {
      schema: RELEASE_SCHEMA, source: { repository: SOURCE_REPOSITORY, commit },
      version: "1.2.0", externalRuntimePaths: EXTERNAL_RUNTIME_PATHS,
      artifacts: await collectArtifacts(fixture),
    };
    await writeFile(path.join(fixture, MANIFEST_NAME), JSON.stringify(manifest));
  };
  await receipt();
  assert.equal((await verifyRelease(fixture, { expectedCommit: commit })).version, "1.2.0");
  await writeFile(path.join(fixture, "dist/server.js"), 'import "./openai-lan-policy.js";\n');
  await receipt();
  assert.equal((await verifyRelease(fixture, { expectedCommit: commit })).version, "1.2.0", "legacy releases with server.js remain valid");
  await rm(path.join(fixture, "dist/server.js"));
  await receipt();
  await assert.rejects(verifyRelease(fixture, { expectedCommit: "b".repeat(40) }), /source commit mismatch/);
  await writeFile(path.join(fixture, "dist/unlisted.js"), "export {};\n");
  await assert.rejects(verifyRelease(fixture), /inventory mismatch/);
  await rm(path.join(fixture, "dist/unlisted.js"));
  await writeFile(path.join(fixture, "deploy/policy.json"), '{"preferredCountry":"US"}\n');
  await assert.rejects(verifyRelease(fixture), /artifact mismatch/);
  // Even a freshly generated set of hashes must not admit an incompatible
  // validator and policy pair, the cause of the previous production crash.
  await receipt();
  await assert.rejects(verifyRelease(fixture), /preflight failed.*invalid canonical policy/);
  await writeFile(path.join(fixture, "deploy/policy.json"), '{"preferredCountry":"auto"}\n');
  await writeFile(path.join(fixture, "dist/bez-version.js"), 'export const BEZ_CLIENT_VERSION = "1.1.29";\n');
  await receipt();
  await assert.rejects(verifyRelease(fixture), /version differs/);
  await writeFile(path.join(fixture, "dist/bez-version.js"), 'export const BEZ_CLIENT_VERSION = "1.2.0";\n');
  await receipt();
  await rm(path.join(fixture, "dist/windows-installer.js"));
  await receipt();
  await assert.rejects(verifyRelease(fixture), /preflight failed/);
  await writeFile(path.join(fixture, "dist/windows-installer.js"), "export {};\n");
  await receipt();
  const live = await mkdtemp(path.join(root, ".tmp/bez-runtime-test-"));
  t.after(() => rm(live, { recursive: true, force: true }));
  for (const directory of [".tmp", "data", "logs", "vpn-testing/results", "deploy/server-88/xray"]) {
    await mkdir(path.join(live, directory), { recursive: true });
  }
  await writeFile(path.join(live, ".env"), "BEZ_RELEASE_FIXTURE=true\n");
  await writeFile(path.join(live, ".tmp/smart-dns-apply.lock"), "", { mode: 0o600 });
  await writeFile(path.join(live, "data/service-catalog.json"), '{"current":true}\n');
  await writeFile(path.join(live, "vpn-testing/test-plan.json"), '{"currentPlan":true}\n');
  await writeFile(path.join(live, "deploy/server-88/xray/config.json"), '{"generation":1}\n');
  await mkdir(path.join(fixture, "data"));
  await writeFile(path.join(fixture, "data/service-catalog.json"), '{"archiveDefault":true}\n');
  await rm(path.join(live, "data"), { recursive: true });
  await symlink(path.join(fixture, "data"), path.join(live, "data"));
  await assert.rejects(bindRuntime({ release: fixture, runtime: live, commit }), /resolves inside the staged release/);
  assert.equal(await readFile(path.join(fixture, "data/service-catalog.json"), "utf8"), '{"archiveDefault":true}\n');
  await rm(path.join(live, "data"));
  await mkdir(path.join(live, "data"));
  await writeFile(path.join(live, "data/service-catalog.json"), '{"current":true}\n');
  const binding = await bindRuntime({ release: fixture, runtime: live, commit });
  assert.equal(binding.preflight.actualEnvironment, true);
  assert.equal(await realpath(path.join(fixture, "data")), await realpath(path.join(live, "data")));
  assert.equal(await readFile(path.join(fixture, "vpn-testing/test-plan.json"), "utf8"), '{"currentPlan":true}\n');
  // Config writers rename candidates atomically; binding the entire generated
  // directory keeps that update in the one existing runtime store.
  await writeFile(path.join(fixture, "deploy/server-88/xray/config.next.json"), '{"generation":2}\n');
  await rename(path.join(fixture, "deploy/server-88/xray/config.next.json"), path.join(fixture, "deploy/server-88/xray/config.json"));
  assert.equal(await readFile(path.join(live, "deploy/server-88/xray/config.json"), "utf8"), '{"generation":2}\n');
  assert.equal((await bindRuntime({ release: fixture, runtime: live, commit })).unchanged, true);
  assert.equal((await verifyRelease(fixture, { expectedCommit: commit })).source.commit, commit);
});

test("runtime bindings serialize SmartDNS across physical releases without sharing private receipts", { skip: process.platform !== "linux", timeout: 15000 }, async (t) => {
  await mkdir(path.join(root, ".tmp"), { recursive: true });
  const workspace = await mkdtemp(path.join(root, ".tmp/bez-shared-lock-test-"));
  t.after(() => rm(workspace, { recursive: true, force: true }));
  const live = path.join(workspace, "runtime");
  for (const directory of [".tmp", "data", "logs", "vpn-testing/results"]) {
    await mkdir(path.join(live, directory), { recursive: true });
  }
  await writeFile(path.join(live, ".env"), "BEZ_RELEASE_FIXTURE=true\n");
  await writeFile(path.join(live, "vpn-testing/test-plan.json"), "{}\n");
  const lockPath = ".tmp/smart-dns-apply.lock";
  const canonicalLock = path.join(live, lockPath);
  const releases = [];
  for (const letter of ["a", "b"]) {
    const release = path.join(workspace, "release-" + letter);
    const commit = letter.repeat(40);
    await mkdir(path.join(release, "dist"), { recursive: true });
    await writeFile(path.join(release, "package.json"), '{"type":"module"}');
    await writeFile(path.join(release, "dist/bez-version.js"), 'export const BEZ_CLIENT_VERSION = "1.2.0";\n');
    for (const name of ["openai-lan-policy", "macos-installer", "windows-installer"]) {
      await writeFile(path.join(release, "dist/" + name + ".js"), "export {};\n");
    }
    await writeFile(path.join(release, MANIFEST_NAME), JSON.stringify({
      schema: RELEASE_SCHEMA, source: { repository: SOURCE_REPOSITORY, commit },
      version: "1.2.0", externalRuntimePaths: EXTERNAL_RUNTIME_PATHS,
      artifacts: await collectArtifacts(release),
    }));
    releases.push({ release, runtime: live, commit });
  }
  await assert.rejects(bindRuntime(releases[0]), /Required runtime path is missing: \.tmp\/smart-dns-apply\.lock/);
  await assert.rejects(lstat(path.join(releases[0].release, "data")), { code: "ENOENT" });
  await writeFile(canonicalLock, "", { flag: "wx", mode: 0o600 });
  const canonicalInfo = await stat(canonicalLock);
  for (const options of releases) {
    await bindRuntime(options);
    const boundInfo = await stat(path.join(options.release, lockPath));
    assert.deepEqual([boundInfo.dev, boundInfo.ino], [canonicalInfo.dev, canonicalInfo.ino]);
    assert.equal((await lstat(path.join(options.release, ".tmp"))).isSymbolicLink(), false);
    const receipt = JSON.parse(await readFile(path.join(options.release, ".tmp/runtime-bindings.json"), "utf8"));
    assert.equal(receipt.sourceCommit, options.commit);
    assert.equal((await bindRuntime(options)).unchanged, true);
  }
  await assert.rejects(lstat(path.join(live, ".tmp/runtime-bindings.json")), { code: "ENOENT" });
  const holder = spawn("flock", ["--exclusive", canonicalLock, process.execPath, "-e", "process.stdout.write('locked\\n');process.stdin.resume()"], {
    stdio: ["pipe", "pipe", "pipe"],
  });
  const exited = new Promise((resolve, reject) => {
    holder.once("exit", resolve);
    holder.once("error", reject);
  });
  try {
    await new Promise<void>((resolve, reject) => {
      holder.stdout.once("data", (chunk) => String(chunk).includes("locked") ? resolve() : reject(new Error("Lock readiness missing")));
      holder.once("error", reject);
      holder.once("exit", (code) => reject(new Error("Lock holder exited before readiness: " + code)));
    });
    for (const { release } of releases) {
      const contender = spawnSync("flock", ["--nonblock", path.join(release, lockPath), process.execPath, "-e", ""], { timeout: 3000 });
      assert.equal(contender.status, 1, "The canonical job must exclude every release job");
    }
  } finally {
    holder.stdin.end();
    await exited;
  }
  for (const { release } of releases) {
    const contender = spawnSync("flock", ["--nonblock", path.join(release, lockPath), process.execPath, "-e", ""], { timeout: 3000 });
    assert.equal(contender.status, 0, "The shared lock must become available after the canonical job exits");
  }
});
