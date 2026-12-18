import test from "node:test";
import assert from "node:assert/strict";
import {existsSync, readFileSync} from "node:fs";
import {createHash} from "node:crypto";
import path from "node:path";
import {spawnSync} from "node:child_process";

const shell = process.env.BEZ_PWSH || (process.platform === "win32" ? "pwsh.exe" : existsSync("/usr/bin/pwsh") ? "/usr/bin/pwsh" : "");
test("Windows ARM readiness accepts only proved Shell outcomes without unexpected UI effects", {skip: !shell, timeout: 30000}, () => {
  const result = spawnSync(shell, ["-NoLogo", "-NoProfile", "-NonInteractive", "-File",
    path.resolve("tests/fixtures/windows-native-readiness.ps1"), "-Root", process.cwd()],
    {encoding: "utf8", timeout: 25000, maxBuffer: 1024 * 1024});
  assert.equal(result.status, 0, result.stdout + result.stderr);
  const proof = JSON.parse(result.stdout.trim());
  assert.equal(proof.schema, "bez.windows.readiness.decisions.validation.v1");
  assert.equal(proof.passed, true);
  assert.equal(proof.parseErrors, 0);
  assert.equal(proof.decisionCases, 17);
  assert.equal(proof.nativeExecution, false);
  assert.equal(proof.uiEffects, false);
  assert.equal(proof.releaseAcceptance, false);
  assert.equal(proof.driverSha256, createHash("sha256")
    .update(readFileSync(path.resolve("scripts/fixtures/windows-native-privacy-ab.ps1"))).digest("hex"));
});

// The observer-only Search exception must retain full path and held identity
// checks; the fixture imports no driver entry point or native declarations.
test("Windows Search postcondition requires the held system package identity", {skip: !shell, timeout: 30000}, () => {
  const result = spawnSync(shell, ["-NoLogo", "-NoProfile", "-NonInteractive", "-File",
    path.resolve("tests/fixtures/windows-native-search-identity.ps1"), "-Root", process.cwd()],
    {encoding: "utf8", timeout: 25000, maxBuffer: 1024 * 1024});
  assert.equal(result.status, 0, result.stdout + result.stderr);
  const proof = JSON.parse(result.stdout.trim());
  assert.equal(proof.schema, "bez.windows.search-identity.validation.v1");
  assert.equal(proof.passed, true);
  assert.equal(proof.parseErrors, 0);
  assert.equal(proof.classificationCases, 32);
  assert.equal(proof.nativeExecution, false);
  assert.equal(proof.uiEffects, false);
  assert.equal(proof.releaseAcceptance, false);
  assert.equal(proof.driverSha256, createHash("sha256")
    .update(readFileSync(path.resolve("scripts/fixtures/windows-native-privacy-ab.ps1"))).digest("hex"));
});
