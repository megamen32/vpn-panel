import {readFileSync} from "node:fs";
import assert from "node:assert/strict";
import {test} from "node:test";

const source=(name)=>readFileSync(new URL("../rust/bez-autoheal/crates/"+name,import.meta.url),"utf8");
test("Windows exposes only the existing read-only updater migration-status",()=>{
  const dispatcher=source("bez-agent/src/runtime_cli.rs");
  assert.match(dispatcher,/#\[cfg\(windows\)\]\s+\["auto-update","migration-status"\]=>windows::updater_migration_status\(\)/);
  assert.doesNotMatch(dispatcher,/\["auto-update","migration-(apply|stop|start)"\]/);
  const win=source("bez-agent/src/runtime_cli/windows.rs");
  const handler=win.split("fn updater_migration_status()")[1]?.split("pub(super) fn")[0];
  assert.ok(handler);
  assert.match(handler,/verify_bundle/);
  assert.match(handler,/inspect_installed_updater/);
  assert.match(handler,/requiresOperatorConsent/);
  assert.doesNotMatch(handler,/stop_job|start_job|TerminateProcess|atomic_write/);
  const os=source("bez-platform/src/adapters/windows_native.rs").split("fn inspect_installed_updater")[1]?.split("pub fn job_running")[0];
  assert.ok(os);
  assert.match(os,/process\(&record, false\)/);
  assert.match(os,/same_path/);
  assert.doesNotMatch(os,/TerminateProcess|lock_job|OpenOptions/);
});
