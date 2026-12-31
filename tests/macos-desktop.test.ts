import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";

test("Mac native tray renders the shared menu and never edits runtime or hosts directly", () => {
  const source = readFileSync(new URL("../rust/bez-autoheal/crates/bez-agent/src/bin/bez-tray.rs", import.meta.url), "utf8");
  const http = readFileSync(new URL("../rust/bez-autoheal/crates/bez-agent/src/bin/bez_tray/http.rs", import.meta.url), "utf8");
  const model = readFileSync(new URL("../rust/bez-autoheal/crates/bez-agent/src/bin/bez_tray/model.rs", import.meta.url), "utf8");
  assert.match(source, /NSStatusBar/);
  assert.match(source, /DesktopMenuNode/);
  for (const field of ["label", "children", "enabled", "checked"]) {
    assert.match(source, new RegExp("\\bnode\\." + field + "\\b"));
  }
  // Startup reads state; only an explicit menu action enters the API mutation path.
  assert.match(model, /Event::Snapshot\(Box::new\(client\.snapshot\(\)\)\)/);
  assert.match(model, /Ok\(Work::Action\(payload\)\)[\s\S]*?client\.action\(payload\)/);
  assert.match(http, /"GET", "\/api\/v1\/state"/);
  assert.match(http, /"GET", "\/api\/v1\/session"/);
  assert.match(http, /let csrf = self\.session\(\)\?;[\s\S]*?"POST",\s*"\/api\/v1\/actions",[\s\S]*?Some\(&csrf\)/);
  assert.match(http, /X-Bez-CSRF/);
  assert.doesNotMatch(source, /BEZ_CLI_PATH|perform_command|\/etc\/hosts|swiftc|macos-native-app/);
});
