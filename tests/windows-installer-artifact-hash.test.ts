import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const pwsh = process.env.BEZ_PWSH || (process.platform === "win32" ? "powershell.exe" : "/usr/bin/pwsh");
const available = process.platform === "win32" || existsSync(pwsh);

test("native Windows installer validates artifact bytes even without Get-FileHash", { skip: !available }, () => {
  const agent = mkdtempSync(join(tmpdir(), "bez-installer-hash-test-"));
  try {
    const harness = join(agent, "hash-test.ps1");
    writeFileSync(harness, readFileSync(new URL("./fixtures/windows-installer-artifact-hash-local.ps1", import.meta.url)));
    const installer = new URL("../scripts/desktop/bez-native-install.ps1", import.meta.url);
    const result = spawnSync(pwsh, ["-NoLogo", "-NoProfile", "-NonInteractive", "-File", harness, fileURLToPath(installer)], {
      encoding: "utf8", timeout: 15_000, maxBuffer: 128 * 1024,
    });
    assert.equal(result.status, 0, result.stderr || result.stdout || String(result.error));
    assert.match(result.stdout, /artifact hash checks passed/);
  } finally {
    rmSync(agent, { recursive: true, force: true });
  }
});
