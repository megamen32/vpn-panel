import test from "node:test";
import assert from "node:assert/strict";
import {mkdtemp, rm} from "node:fs/promises";
import {existsSync} from "node:fs";
import {tmpdir} from "node:os";
import path from "node:path";
import {spawnSync} from "node:child_process";

const shell = process.env.BEZ_PWSH || (process.platform === "win32" ? "pwsh.exe" : existsSync("/usr/bin/pwsh") ? "/usr/bin/pwsh" : "");
test("Windows registration validates exact launcher paths and fixed native actions", {skip: !shell, timeout: 30000}, async () => {
  const temporary = await mkdtemp(path.join(tmpdir(), "bez-registration-"));
  try {
    const result = spawnSync(shell, ["-NoLogo", "-NoProfile", "-NonInteractive", "-File",
      path.resolve("tests/fixtures/windows-native-registration.ps1"), process.cwd(), temporary],
      {encoding: "utf8", timeout: 25000, maxBuffer: 1024 * 1024});
    assert.equal(result.status, 0, result.stdout + result.stderr);
    const evidence = JSON.parse(result.stdout.trim());
    assert.equal(evidence.schema, "bez.windows.registration.validation.v1");
    assert.equal(evidence.passed, true);
    assert.equal(evidence.decisionCases, 16);
    assert.equal(evidence.literalSpecialPaths, true);
    assert.equal(evidence.unexpectedArgumentsRejected, true);
    assert.equal(evidence.nativeParserCases, process.platform === "win32" ? 7 : 0);
    assert.equal(evidence.shortcutRoundTrips.length, process.platform === "win32" ? 2 : 0);
  } finally { await rm(temporary, {recursive: true, force: true}); }
});
