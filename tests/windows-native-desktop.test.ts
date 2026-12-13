import test from "node:test";
import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { resolve } from "node:path";

const pwsh = process.env.BEZ_PWSH || (process.platform === "win32" ? "powershell.exe" : "/usr/bin/pwsh");
test("Windows desktop fixture preserves foreign and recycled process identities", { skip: !existsSync(pwsh) && process.platform !== "win32" }, () => {
  const result = spawnSync(pwsh, ["-NoLogo", "-NoProfile", "-NonInteractive", "-File", resolve("tests/fixtures/windows-native-desktop.ps1"), "-Source", resolve("scripts/fixtures/windows-native-desktop.ps1")], { encoding: "utf8", timeout: 30_000 });
  assert.ifError(result.error);
  assert.equal(result.status, 0, result.stderr || result.stdout);
  assert.match(result.stdout, /desktop identity checks passed/);
});
