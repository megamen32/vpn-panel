import assert from "node:assert/strict";
import test from "node:test";
import { checkPackageEvidence } from "../scripts/check-macos-package-evidence.mjs";

const sourceCommit = "a".repeat(40);
const platform = "macos-x64";
const version = "1.4.2";
const file = "Bez-1.4.2-macos-x64.pkg";
const digest = "b".repeat(64);
const expected = { sourceCommit, platform, version, file };
const receipt = { schema: "bez.desktop.installer.v1", ...expected, size: 12, sha256: digest, signing: "unsigned" };
const artifact = { size: 12, sha256: digest };
const artifacts = Object.fromEntries(["bez", "bez-tray", "bez-native-xray", "bez-native-dns"].map(name => [name, { bytes: 12, sha256: digest }]));
const runtime = { schema: "bez.runtime.v1", sourceCommit, platform, version, artifacts };

test("locally built unsigned lab package matches exact commit and installed runtime evidence", () => {
  assert.doesNotThrow(() => checkPackageEvidence({ expected, receipt, artifact, runtime, nativeFiles: artifacts }));
});

test("rejects a wrong source, version, package bytes, or replaced installed native component", () => {
  const cases = [
    { receipt: { ...receipt, sourceCommit: "c".repeat(40) } },
    { receipt: { ...receipt, version: "1.4.3" } },
    { artifact: { ...artifact, size: 13 } },
    { runtime: { ...runtime, platform: "macos-arm64" } },
    { nativeFiles: { ...artifacts, "bez-native-dns": { bytes: 11, sha256: digest } } },
  ];
  for (const patch of cases) assert.throws(() => checkPackageEvidence({ expected, receipt, artifact, runtime, nativeFiles: artifacts, ...patch }));
});
