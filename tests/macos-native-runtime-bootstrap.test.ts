import test from "node:test";
import assert from "node:assert/strict";
import {spawnSync} from "node:child_process";
import {bezMacInstallerScript} from "../src/macos-installer.js";

test("packaged setup adopts the verified native runtime and keeps one-time install out of native dispatch", () => {
  const script=bezMacInstallerScript("https://panel.example","fixture-token");
  assert.match(script,/activate_native_cli\(\)/);
  assert.match(script,/"\$BEZ_RUNTIME_DIR\/bez" runtime bootstrap "\$BEZ_RUNTIME_DIR"/);
  assert.match(script,/BEZ_RUST_ADAPTER=1 BEZ_SETUP_APPLY=1/);
  const native=script.indexOf("# Native installed commands enter Rust before legacy setup locks.");
  assert.ok(native>=0 && native<script.indexOf("# Global has one deadline"));
  assert.match(script.slice(native,script.indexOf("# Global has one deadline")),/setup\|setup-recover\|setup-privileges\|install\|web-rollback/);
  assert.equal(spawnSync("bash",["-n"],{input:script,encoding:"utf8"}).status,0);
});
test("default desktop service uses native serve and visible quit-aware tray", () => {
  const script=bezMacInstallerScript("https://panel.example","fixture-token");
  const web=script.slice(script.indexOf("write_web_plist()"),script.indexOf("write_web_python_rollback_plist()"));
  assert.match(web,/<string>serve<\/string><string>--port<\/string>/);
  assert.doesNotMatch(web,/BEZ_RUST_WEB_CANARY|<key>BEZ_WEB_CSRF<\/key>/);
  const tray=script.slice(script.indexOf("write_tray_app()"),script.indexOf("start_tray()"));
  assert.match(tray,/<key>SuccessfulExit<\/key><false\/>/);
  assert.match(tray,/<key>LimitLoadToSessionType<\/key><string>Aqua<\/string>/);
});
