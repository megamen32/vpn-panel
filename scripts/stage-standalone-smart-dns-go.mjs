#!/usr/bin/env node
// Source-only candidate builder. This does not produce an admitted runtime slot.
import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import { lstat, mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { promisify } from "node:util";

const execute = promisify(execFile);
const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const modulePath = "scripts/smartdns-go/";
const executable = "bez-smart-dns-go";
const targets = { "macos-x64": "amd64", "macos-arm64": "arm64" };
const machCpu = { amd64: 0x01000007, arm64: 0x0100000c };
const toolchain = "go1.26.4";
const sha40 = /^[0-9a-f]{40}$/;
const maxBinary = 16 * 1024 * 1024;

export function parseArgs(args) {
  const values = {};
  const allowed = ["--commit", "--platform", "--out"];
  for (let i = 0; i < args.length; i += 2) {
    const [option, value] = args.slice(i, i + 2);
    if (!allowed.includes(option) || Object.hasOwn(values, option) || !value || value.startsWith("--")) {
      throw Error("invalid standalone Go DNS staging options");
    }
    values[option] = value;
  }
  const { "--commit": commit, "--platform": platform, "--out": out } = values;
  if (!sha40.test(commit ?? "") || !Object.hasOwn(targets, platform) || !out) {
    throw Error("usage: --commit SHA --platform macos-x64|macos-arm64 --out NEW_DIR");
  }
  return { commit, platform, arch: targets[platform], out };
}

export function moduleInputs(tree) {
  const rows = tree.split("\0").filter(Boolean);
  if (rows.length === 0 || rows.length > 128) throw Error("unexpected Go module tree size");
  const files = rows.flatMap((row) => {
    const entry = /^([0-9]{6}) (blob|tree) ([0-9a-f]{40})\t(.*)$/.exec(row);
    if (!entry || !entry[4].startsWith(modulePath)) throw Error("unexpected Go module tree entry");
    const [, mode, kind, object, path] = entry;
    const file = path.slice(modulePath.length);
    if (!/(?:\.go$|^go\.(?:mod|sum)$)/.test(file)) return [];
    if (!/^[\w.-]+$/.test(file) || (mode !== "100644" && mode !== "100755") || kind !== "blob") {
      throw Error("unsafe Go module input");
    }
    return [{ file, object }];
  });
  const names = new Set(files.map(({ file }) => file));
  if (names.size !== files.length || !names.has("go.mod") || !names.has("main.go")) {
    throw Error("Go module inputs are missing or duplicated");
  }
  return files;
}

export function goBuildEnv(arch, env = process.env) {
  if (!Object.hasOwn(machCpu, arch)) throw Error("unsupported macOS architecture");
  return {
    ...env, GOOS: "darwin", GOARCH: arch, GOAMD64: "v1", GOARM64: "v8.0", CGO_ENABLED: "0",
    GOPROXY: "off", GOSUMDB: "off", GONOPROXY: "", GONOSUMDB: "", GOPRIVATE: "", GOVCS: "*:off",
    GOFLAGS: "", GOENV: "off", GOWORK: "off", GOEXPERIMENT: "", GOAUTH: "off",
    GOTOOLCHAIN: "local", GOTELEMETRY: "off", GOCACHEPROG: "", GO_EXTLINK_ENABLED: "0",
  };
}

export function assertMachO(bytes, arch) {
  if (!Object.hasOwn(machCpu, arch) || bytes.length < 40 || bytes.length > maxBinary
      || bytes.readUInt32LE(0) !== 0xfeedfacf || bytes.readUInt32LE(4) !== machCpu[arch]
      || bytes.readUInt32LE(12) !== 2 || bytes.readUInt32LE(16) === 0
      || bytes.readUInt32LE(20) < 8 || bytes.readUInt32LE(20) > bytes.length - 32) {
    throw Error("standalone Go DNS is not a matching thin Mach-O executable");
  }
}

async function stage({ commit, platform, arch, out }) {
  const output = resolve(out);
  const git = (args, encoding = "utf8") => execute("git", args, {
    cwd: repoRoot, timeout: 10_000, maxBuffer: 2 * 1024 * 1024, encoding,
  });
  const resolved = (await git(["rev-parse", "--verify", commit + "^{commit}"])).stdout.trim();
  if (resolved !== commit) throw Error("Go DNS staging requires the exact source commit");
  const files = moduleInputs((await git(["ls-tree", "-z", "--full-tree", commit, modulePath])).stdout);
  const env = goBuildEnv(arch);
  const version = (await execute("go", ["env", "GOVERSION"], { env, timeout: 10_000 })).stdout.trim();
  if (version !== toolchain) throw Error(`Go DNS staging requires ${toolchain}; found ${version}`);
  const scratch = await mkdtemp(join(dirname(output), ".bez-smart-dns-go-"));
  try {
    const source = join(scratch, "src");
    const binary = join(scratch, executable);
    await mkdir(source, { mode: 0o700 });
    for (const { file, object } of files) {
      const { stdout } = await git(["cat-file", "blob", object], "buffer");
      await writeFile(join(source, file), stdout, { flag: "wx", mode: 0o600 });
    }
    await execute("go", ["build", "-mod=readonly", "-trimpath", "-buildvcs=false",
      "-ldflags=-s -w -buildid=", "-o", binary, "."], {
      env, cwd: source, timeout: 180_000, maxBuffer: 2 * 1024 * 1024,
    });
    const stat = await lstat(binary);
    if (!stat.isFile() || stat.size > maxBinary) throw Error("invalid Go DNS candidate file");
    const bytes = await readFile(binary);
    assertMachO(bytes, arch);
    const receipt = {
      schema: "bez.smart-dns-go.candidate.v1", sourceCommit: commit, platform, goVersion: version,
      artifact: { name: executable, bytes: bytes.length, sha256: createHash("sha256").update(bytes).digest("hex") },
      runtimeAdmitted: false,
    };
    // Never overwrite an earlier stage. A missing receipt is an incomplete stage.
    await mkdir(output, { mode: 0o700 });
    await writeFile(join(output, executable), bytes, { flag: "wx", mode: 0o700 });
    await writeFile(join(output, "candidate.json"), JSON.stringify(receipt, null, 2) + "\n",
      { flag: "wx", mode: 0o600 });
    return receipt;
  } finally {
    await rm(scratch, { recursive: true, force: true });
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  try {
    console.log(JSON.stringify(await stage(parseArgs(process.argv.slice(2))), null, 2));
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}
