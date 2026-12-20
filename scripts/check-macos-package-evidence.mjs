import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { basename, join } from "node:path";
import { pathToFileURL } from "node:url";

const programs = ["bez", "bez-tray", "bez-native-xray", "bez-native-dns"];
const identity = ({ sourceCommit, platform, version }) => ({ sourceCommit, platform, version });

export function checkPackageEvidence({ expected, receipt, artifact, runtime, nativeFiles }) {
  assert.equal(receipt.schema, "bez.desktop.installer.v1");
  assert.deepEqual(identity(receipt), identity(expected));
  assert.equal(receipt.file, expected.file);
  assert.equal(receipt.signing, "unsigned", "fixture only checks locally built lab packages");
  assert.deepEqual(artifact, { size: receipt.size, sha256: receipt.sha256 });
  assert.equal(runtime.schema, "bez.runtime.v1");
  assert.deepEqual(identity(runtime), identity(expected));
  for (const program of programs) {
    assert.ok(runtime.artifacts[program], program);
    assert.deepEqual(nativeFiles[program], runtime.artifacts[program], program);
  }
}

const readJson = path => JSON.parse(readFileSync(path, "utf8"));
const readBytes = path => {
  const bytes = readFileSync(path);
  return { bytes: bytes.length, sha256: createHash("sha256").update(bytes).digest("hex") };
};

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const [pkg, sourceCommit, platform, version, runtimePath] = process.argv.slice(2);
  assert.equal(process.argv.length, 7);
  const bytes = readBytes(pkg);
  const receipt = readJson(pkg + ".json");
  const runtime = readJson(join(runtimePath, "runtime-manifest.json"));
  checkPackageEvidence({
    expected: { sourceCommit, platform, version, file: basename(pkg) },
    receipt,
    artifact: { size: bytes.bytes, sha256: bytes.sha256 },
    runtime,
    nativeFiles: Object.fromEntries(programs.map(name => [name, readBytes(join(runtimePath, name))])),
  });
  console.log(JSON.stringify({ sourceCommit, platform, version, pkgSha256: bytes.sha256, runtime: runtime.artifacts }));
}
