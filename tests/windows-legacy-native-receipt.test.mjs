import {readFileSync} from "node:fs";
import assert from "node:assert/strict";
import {test} from "node:test";
const file=(path)=>readFileSync(new URL("../"+path,import.meta.url),"utf8");
test("manual migration fixture checks installed identity and read-only state before stop",()=>{
  const text=file("scripts/test-windows-native-update.ps1");
  const check=text.split("function Confirm-ReadOnlyMigrationStatus")[1]?.split("function Invoke-OwnedLegacyMigrationFallback")[0];
  assert.ok(check);
  assert.match(check,/runtime','identity','--json/);
  assert.match(check,/installedUpdaterExe/);
  assert.match(check,/Settings-Hash/);
  assert.match(check,/Read-ExactMigrationJob/);
  assert.match(check,/auto-update','migration-status/);
  assert.doesNotMatch(check,/runtime','stop|runtime','start/);
  assert.match(text,/\$failures\.Add\(\$_\.Exception\.Message\)[\s\S]*Invoke-OwnedLegacyMigrationFallback[\s\S]*if\(\$failures\.Count\)\{throw/);
  const workflow=file(".github/workflows/bez-native-windows.yml");
  assert.match(workflow,/workflow_dispatch.*acceptance\/windows-final-migration.*github\.actor == github\.repository_owner.*github\.triggering_actor == github\.repository_owner.*inputs\.verify_legacy_migration_fallback/);
});
