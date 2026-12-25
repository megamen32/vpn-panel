import test from "node:test";
import assert from "node:assert/strict";
import {mkdtemp, rm} from "node:fs/promises";
import {existsSync} from "node:fs";
import {tmpdir} from "node:os";
import path from "node:path";
import {spawnSync} from "node:child_process";

const shell = process.env.BEZ_PWSH || (process.platform === "win32" ? "pwsh.exe" : existsSync("/usr/bin/pwsh") ? "/usr/bin/pwsh" : "");
test("Windows native failures retain bounded redacted diagnostics before fixture cleanup", {skip: !shell, timeout: 30000}, async () => {
  const temporary = await mkdtemp(path.join(tmpdir(), "bez-native-diagnostics-"));
  try {
    const result = spawnSync(shell, ["-NoLogo", "-NoProfile", "-NonInteractive", "-File",
      path.resolve("tests/fixtures/windows-native-diagnostics.ps1"), process.cwd(), temporary],
      {encoding: "utf8", timeout: 25000, maxBuffer: 1024 * 1024});
    assert.equal(result.status, 0, result.stdout + result.stderr);
    const evidence = JSON.parse(result.stdout.trim());
    assert.equal(evidence.schema, "bez.windows.native.diagnostics.acceptance.v1");
    for (const field of ["redacted", "bounded", "phaseRecorded", "pipeStageRecorded", "staleStageRejected", "nativeFailurePreserved", "allowlistOnly", "reparseRejected"]) {
      assert.equal(evidence[field], true, field);
    }
  } finally { await rm(temporary, {recursive: true, force: true}); }
});
