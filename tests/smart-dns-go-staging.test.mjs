import assert from "node:assert/strict";
import { test } from "node:test";
import { mkdtemp, writeFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { assertMachO, goBuildEnv, moduleInputs, parseArgs } from "../scripts/stage-standalone-smart-dns-go.mjs";
import { verifyRuntimeFiles } from "../scripts/build-native-runtime.mjs";

const sha = "a".repeat(40);
const args = (platform) => ["--commit", sha, "--platform", platform, "--out", "fresh-output"];

test("only fixed macOS targets, full source SHA, and fresh output arguments are accepted", () => {
  assert.equal(parseArgs(args("macos-x64")).arch, "amd64");
  assert.equal(parseArgs(args("macos-arm64")).arch, "arm64");
  for (const argv of [args("windows-x64"), args("../amd64"), [...args("macos-x64"), "--out", "x"],
    ["--commit", "main", ...args("macos-x64").slice(2)], ["--commit", sha]]) {
    assert.throws(() => parseArgs(argv), /staging options|usage/);
  }
});

test("Go environment does not inherit caller target, network, workspace or build flags", () => {
  const clean = goBuildEnv("arm64", { PATH: "/toolchain/bin", GOOS: "windows", GOFLAGS: "-mod=vendor",
    GOPROXY: "https://example.test", GOENV: "/tmp/settings", GOCACHE: "/tmp/cache" });
  assert.equal(clean.PATH, "/toolchain/bin");
  assert.equal(clean.GOCACHE, "/tmp/cache");
  assert.equal(clean.GOOS, "darwin");
  assert.equal(clean.GOARCH, "arm64");
  assert.equal(clean.CGO_ENABLED, "0");
  assert.equal(clean.GOFLAGS, "");
  assert.equal(clean.GOPROXY, "off");
  assert.equal(clean.GOWORK, "off");
  assert.equal(clean.GOENV, "off");
});

test("candidate must be a thin executable for the named Mach-O architecture", () => {
  const header = Buffer.alloc(40);
  header.writeUInt32LE(0xfeedfacf, 0);
  header.writeUInt32LE(0x0100000c, 4);
  header.writeUInt32LE(2, 12);
  header.writeUInt32LE(1, 16);
  header.writeUInt32LE(8, 20);
  assert.doesNotThrow(() => assertMachO(header, "arm64"));
  assert.throws(() => assertMachO(header, "amd64"), /Mach-O/);
  assert.throws(() => assertMachO(header.subarray(0, 32), "arm64"), /Mach-O/);
  header.writeUInt32LE(6, 12);
  assert.throws(() => assertMachO(header, "arm64"), /Mach-O/);
});

test("only regular, directly tracked Go module files can become compiler inputs", () => {
  const row = (mode, file) => `${mode} blob ${sha}\tscripts/smartdns-go/${file}\0`;
  const mod = row("100644", "go.mod");
  const source = row("100644", "main.go");
  assert.deepEqual(moduleInputs(mod + source + row("100644", "README.md")).map((e) => e.file), ["go.mod", "main.go"]);
  for (const tree of [mod + row("120000", "main.go"), mod + row("100644", "../main.go"), mod + source + source]) {
    assert.throws(() => moduleInputs(tree), /Go module/);
  }
});

test("an extra Go DNS artifact remains outside the strict runtime admission contract", async (t) => {
  const dir = await mkdtemp(join(tmpdir(), "bez-godns-slot-"));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const artifact = { sha256: "a".repeat(64), bytes: 42 };
  await writeFile(join(dir, "runtime-manifest.json"), JSON.stringify({
    schema: "bez.runtime.v1", sourceCommit: sha, version: "1.4.3", platform: "macos-arm64",
    artifacts: Object.fromEntries(["bez", "bez-tray", "bez-native-xray", "bez-native-dns", "bez-smart-dns-go"]
      .map((name) => [name, artifact])),
  }));
  await assert.rejects(verifyRuntimeFiles(dir), /manifest contract/);
});
