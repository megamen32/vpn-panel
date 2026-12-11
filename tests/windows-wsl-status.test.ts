import test from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { spawnSync } from "node:child_process";
import { windowsWslDiagnosticsPowerShell } from "../src/windows-wsl-status.js";
import { bezWindowsInstallerScript } from "../src/windows-installer.js";

const pwsh = process.env.BEZ_PWSH || (process.platform === "win32" ? "powershell.exe" : "/usr/bin/pwsh");
const available = process.platform === "win32" || existsSync(pwsh);
test("Windows WSL diagnostics are an explicit read-only CLI operation", () => {
  const script = bezWindowsInstallerScript("https://candidate.invalid", "fixture-token");
  assert.match(script, /'wsl-status' \{.*Get-BezWslStatus/);
  assert.match(script, /interactive_user_required/);
  const source = windowsWslDiagnosticsPowerShell();
  assert.doesNotMatch(source, /--shutdown|--terminate|Set-Content|New-ItemProperty|Set-ItemProperty/);
  assert.match(source, /WaitForExit\(12000\)/);
});

test("WSL diagnostics preserve configuration, report 403 and only probe running named distributions", { skip: !available, timeout: 20000 }, () => {
  const dir = mkdtempSync(join(tmpdir(), "bez-wsl-test-"));
  try {
    const script = join(dir, "fixture.ps1");
    writeFileSync(join(dir, ".wslconfig"), "[wsl2]\nnetworkingMode=mirrored\nautoProxy=true\n[experimental]\nautoProxy=false\n");
    const harness = [
      "param([string]$HomeDir)",
      "$ErrorActionPreference=\'Stop\'",
      "$env:USERPROFILE=$HomeDir",
      windowsWslDiagnosticsPowerShell(),
      "$script:Calls=0;$script:IsSystem=$false;$script:Ready=$true",
      "function Test-BezWslUserContext { return (-not $script:IsSystem) }",
      "function Get-BezProxyPorts { return @{HttpUrl=\'http://127.0.0.1:28109\'} }",
      "function Test-BezProxyReady($Ports) { return $script:Ready }",
      "function Invoke-BezWslCommand([string[]]$Arguments,[switch]$ListOutput) {",
      "  $script:Calls++",
      "  if ($ListOutput) { return @{ok=$true;code=\'completed\';exit=0;text=(\'Ubuntu\'+[Environment]::NewLine+\'Debian\')} }",
      "  if ($Arguments[1] -cne \'Ubuntu\') { throw \'unapproved distribution\' }",
      "  if ($Arguments -contains \'getent\') { return @{ok=$true;code=\'completed\';exit=0;text=\'192.0.2.1 STREAM\'} }",
      "  $status=if ($Arguments -contains \'--proxy\') { \'200\' } else { \'403\' }",
      "  return @{ok=$true;code=\'completed\';exit=0;text=$status}",
      "}",
      "$initial=Get-BezWslStatus \'\';$initialCalls=$script:Calls",
      "$missing=Get-BezWslStatus \'Stopped\';$missingCalls=$script:Calls",
      "$probe=Get-BezWslStatus \'Ubuntu\';$probeCalls=$script:Calls",
      "$script:Ready=$false;$unowned=Get-BezWslStatus \'Ubuntu\'",
      "$script:IsSystem=$true;$before=$script:Calls;$system=Get-BezWslStatus \'Ubuntu\'",
      "@{initial=$initial;initialCalls=$initialCalls;missing=$missing;missingCalls=$missingCalls;probe=$probe;probeCalls=$probeCalls;unowned=$unowned;system=$system;systemCalls=($script:Calls-$before)} | ConvertTo-Json -Depth 10 -Compress"
    ].join("\n");
    writeFileSync(script, harness);
    const result = spawnSync(pwsh, ["-NoLogo","-NoProfile","-NonInteractive","-File",script,dir], { encoding:"utf8",timeout:12000 });
    assert.equal(result.status,0,result.stderr);
    const out = JSON.parse(result.stdout);
    assert.deepEqual(out.initial.settings,{networkingMode:"mirrored",autoProxy:"true",dnsTunneling:"default"});
    assert.deepEqual(out.initial.running,["Ubuntu","Debian"]);
    assert.equal(out.initialCalls,1);
    assert.equal(out.missing.status,"distribution_not_running");
    assert.equal(out.missingCalls,2);
    assert.equal(out.probeCalls,9);
    assert.equal(out.probe.status,"probed");
    assert.equal(out.probe.ownedProxyReady,true);
    assert.deepEqual(out.probe.probes.map((p: any)=>p.httpCode),[403,200,403,200]);
    assert.equal(out.unowned.probes.filter((p: any)=>p.state==="owned_proxy_unavailable").length,2);
    assert.equal(out.system.status,"interactive_user_required");
    assert.equal(out.systemCalls,0);
  } finally { rmSync(dir,{recursive:true,force:true}); }
});
