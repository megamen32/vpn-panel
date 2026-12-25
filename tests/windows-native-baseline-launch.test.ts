import test from "node:test";
import assert from "node:assert/strict";
import {mkdtemp, rm} from "node:fs/promises";
import {existsSync} from "node:fs";
import {tmpdir} from "node:os";
import path from "node:path";
import {spawnSync} from "node:child_process";

const shell = process.env.BEZ_PWSH || (process.platform === "win32" ? "pwsh.exe" : existsSync("/usr/bin/pwsh") ? "/usr/bin/pwsh" : "");
test("Old Windows baseline uses disk handles and waits only for its direct launcher", {skip: !shell, timeout: 35000}, async () => {
  const temporary = await mkdtemp(path.join(tmpdir(), "bez-baseline-launch-"));
  try {
    const result = spawnSync(shell, ["-NoLogo", "-NoProfile", "-NonInteractive", "-File",
      path.resolve("tests/fixtures/windows-native-baseline-launch.ps1"), process.cwd(), temporary],
      {encoding: "utf8", timeout: 30000, maxBuffer: 1024 * 1024});
    assert.equal(result.status, 0, result.stdout + result.stderr);
    const proof = JSON.parse(result.stdout.trim());
    assert.equal(proof.compiled, true);
    assert.equal(proof.passed, true);
    assert.equal(proof.actualWindowsExecution, process.platform === "win32");
    assert.equal(proof.nativeCases, process.platform === "win32" ? 1 : 0);
    if (process.platform === "win32") {
      for (const name of ["directLauncherExited", "descendantAliveAfterDirectExit", "descendantDiskHandles", "stdoutObserved", "stderrObserved", "ownedChildStopped"])
        assert.equal(proof[name], true, name);
    }
  } finally { await rm(temporary, {recursive: true, force: true}); }
});
