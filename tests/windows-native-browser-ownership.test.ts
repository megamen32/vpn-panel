import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { tmpdir } from "node:os";
import { spawnSync } from "node:child_process";

const pwsh = process.env.BEZ_PWSH || (process.platform === "win32" ? "pwsh.exe" : "/usr/bin/pwsh");
const browser = (ProcessId: number, ParentProcessId: number, CommandLine: string | null) => ({ ProcessId, ParentProcessId, CommandLine });
const cases = [
  { name: "the page, its children and grandchildren", owned: [], processes: [
    browser(12, 11, "msedge.exe --type=gpu"), browser(11, 10, "msedge.exe --type=utility"),
    browser(10, 1, 'msedge.exe --single-argument http://127.0.0.1:28110/'),
  ], close: [10, 11, 12] },
  { name: "a helper without a page is left alone", owned: [], processes: [
    browser(20, 1, "msedge.exe --no-startup-window"), browser(21, 20, "msedge.exe --type=renderer"),
  ], close: [] },
  { name: "a helper that appears after the page was closed", owned: [10], processes: [
    browser(30, 1, "msedge.exe --no-startup-window"), browser(31, 1, "msedge.exe https://example.org/"), browser(32, 1, null),
  ], close: [30] },
  { name: "a page with a similar address", owned: [], processes: [browser(40, 1, "chrome.exe http://127.0.0.1:281100/")], close: [] },
];

test("only the browser that the installer opened is closed", () => {
  const dir = mkdtempSync(join(tmpdir(), "bez-browser-ownership-"));
  try {
    const script = join(dir, "run.ps1"), input = join(dir, "cases.json");
    writeFileSync(input, JSON.stringify(cases));
    writeFileSync(script, [
      "param([string]$Source,[string]$Cases)", "Set-StrictMode -Version Latest;$ErrorActionPreference='Stop'", ". $Source",
      "$out=@(foreach($case in (Get-Content -Raw -LiteralPath $Cases|ConvertFrom-Json)){@{name=$case.name;close=@((Select-OwnedBrowsers @($case.processes) @($case.owned)).close|Sort-Object)}})",
      "ConvertTo-Json -InputObject $out -Depth 5 -Compress",
    ].join("\n"));
    const run = spawnSync(pwsh, ["-NoLogo", "-NoProfile", "-NonInteractive", "-File", script, resolve("scripts/fixtures/windows-native-browser-ownership.ps1"), input], { encoding: "utf8", timeout: 90_000 });
    assert.ifError(run.error);
    assert.equal(run.status, 0, run.stderr);
    const seen = JSON.parse(run.stdout) as Array<{ name: string; close: number[] }>;
    assert.deepEqual(seen.map(({ name, close }) => ({ name, close })), cases.map(({ name, close }) => ({ name, close })));
  } finally { rmSync(dir, { recursive: true, force: true }); }
});
