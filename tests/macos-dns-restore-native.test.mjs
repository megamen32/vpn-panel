import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { renderNativeRestoreFixture } from "../scripts/check-macos-dns-restore.mjs";

test("native fixture uses the checked-in rollback implementation and no default write path",()=>{
  const read=(name)=>readFileSync(new URL("../"+name,import.meta.url),"utf8");
  const source=renderNativeRestoreFixture(
    read("src/macos-smart-dns.ts"),read("src/bez-smart-dns-core.ts"),
    read("scripts/desktop/MacDnsRestoreFixture.swift"),
  );
  assert.match(source,/preferencesID == nil && !SCPreferencesApplyChanges/);
  assert.match(source,/SCNetworkServiceCopy\(readback/);
  assert.match(source,/func configure\(action: String, snapshot: URL, target: String\?, preferencesID: CFString\? = nil/);
  assert.match(source,/configure\(action: "restore", snapshot: journal, target: serviceID, preferencesID: prefsID\)/);
  assert.doesNotMatch(source,/CommandLine.arguments\[3\]/);
  assert.throws(()=>renderNativeRestoreFixture("","",source),/production/);
});
test("only the exact hosted DNS fixture may run the isolated commit with sudo",()=>{
  const read=(name)=>readFileSync(new URL("../"+name,import.meta.url),"utf8");
  const driver=read("scripts/check-macos-dns-restore.mjs");
  const native=read("scripts/desktop/MacDnsRestoreFixture.swift");
  assert.ok(driver.includes('!["refs/heads/acceptance/macos-dns-restore","refs/heads/acceptance/macos-owned-network-restore"].includes(process.env.GITHUB_REF)'));
  assert.ok(driver.includes('process.env.RUNNER_ENVIRONMENT!=="github-hosted"'));
  assert.match(driver,/run\("restore fixture","\/usr\/bin\/sudo",\["-n","--",executable,directory\]\)/);
  assert.match(native,/realpath\(path, nil\)/);
  assert.match(native,/physicalPath\("\/tmp"\)/);
  assert.match(native,/lstat\(canonical\.path, &directory\)/);
  assert.match(native,/SCError\(\)/);
});
