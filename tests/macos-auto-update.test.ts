import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import test from "node:test";
import { macosBezWebUiPython, bezMacInstallerScript } from "../src/macos-installer.js";

const base = "https://candidate.invalid";
const script = () => bezMacInstallerScript(base, "test-profile");
function block(s: string, start: string, end: string) {
  const i = s.indexOf("\n" + start);
  const j = s.indexOf("\n" + end, i + 1);
  assert.ok(i >= 0 && j > i);
  return s.slice(i, j);
}
function cliCase(action: string, enabled: boolean, failed = false) {
  const source = script();
  const setup = [
    "set -euo pipefail", "BEZ_PYTHON=/usr/bin/python3",
    "APP_DIR=$(mktemp -d); trap 'rm -rf \"$APP_DIR\"' EXIT",
    "CLI_VERSION=1.1.16; CLI_LATEST_VERSION=''; CLI_PATH=$APP_DIR/bez",
    "AUTO_UPDATE_REQUEST_PATH=$APP_DIR/auto-update-request",
    "AUTO_UPDATE_STATE_PATH=$APP_DIR/auto-update",
    "CLI_UPDATE_STATUS_PATH=$APP_DIR/status",
    "printf 'enabled=" + (enabled ? "1" : "0") + "\\n' > \"$AUTO_UPDATE_STATE_PATH\"",
    "auto_update_enabled() { grep -qx enabled=1 \"$AUTO_UPDATE_STATE_PATH\"; }",
    "check_cli_update() { CLI_LATEST_VERSION=1.1.18; echo CHECK; }",
    "cli_update_available() { [[ \"$1\" != \"$2\" ]]; }",
    "write_cli_update_status() { echo STATUS:$2; }",
    "start_auto_update() { echo KICK; }",
    "ensure_auto_update_agent() { echo ENSURE; }",
    "auto_update_agent_running() { return 1; }",
    "auto_update_loaded() { return 1; }",
    "stop_auto_update() { echo STOP; }",
    "die() { echo \"$*\" >&2; exit 1; }",
    "upgrade_bez() { echo LEGACY-IN-PROCESS; }",
    "recommended_policy_sync() { echo POLICY-SYNC; }",
    "printf '#!/bin/bash\\ncase \"$1\" in upgrade) echo UPGRADE; exit " + (failed ? "1" : "0") + ";; version) echo 1.1.18;; esac\\n' > \"$CLI_PATH\"; chmod 700 \"$CLI_PATH\"",
  ].join("\n");
  return spawnSync("/bin/bash", ["-c", setup + block(source, "auto_update_bez() {", "install_cli() {") + "\nauto_update_bez " + action], {encoding: "utf8", timeout: 5000});
}

test("checking an available version kicks off installation immediately when automatic updates are enabled", () => {
  const r = cliCase("check", true);
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.stdout, /CHECK[\s\S]*KICK/);
  assert.doesNotMatch(cliCase("check", false).stdout, /KICK/);
});
test("manual update is available with automatic updates disabled and queues durable work", () => {
  const r = cliCase("now", false);
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.stdout, /KICK/);
});
test("updater uses independent CLI process and records failure instead of reporting success", () => {
  const good = cliCase("run", true);
  assert.equal(good.status, 0, good.stderr);
  assert.match(good.stdout, /UPGRADE[\s\S]*STATUS:updated/);
  assert.doesNotMatch(good.stdout, /LEGACY-IN-PROCESS/);
  const bad = cliCase("run", true, true);
  assert.notEqual(bad.status, 0);
  assert.match(bad.stdout, /UPGRADE[\s\S]*STATUS:error/);
  assert.doesNotMatch(bad.stdout, /STATUS:updated/);
  assert.doesNotMatch(cliCase("run", false).stdout, /CHECK|UPGRADE/);
});
test("launchd checks every fifteen minutes and has an independent manual update endpoint", () => {
  const s = script();
  const launch = block(s, "write_auto_update_plist() {", "auto_update_status() {");
  assert.match(launch, /<key>StartInterval<\/key><integer>900<\/integer>/);
  assert.doesNotMatch(launch, /kickstart -k/);
  const web = macosBezWebUiPython(JSON.stringify(base), JSON.stringify("test-profile"));
  assert.match(web, /id="cli-update-now"/);
  assert.match(web, /run_cli\(\["auto-update", "now"\]\)/);
  assert.match(web, /setInterval\(refreshCliUpdate, 5000\)/);
});
test("status comes from the installed CLI and cannot advertise an already installed update", () => {
  const web = macosBezWebUiPython(JSON.stringify(base), JSON.stringify("test-profile"));
  const py = [
    "import tempfile, os, json, time",
    "from pathlib import Path",
    "with tempfile.TemporaryDirectory() as d:",
    "    CLI_PATH=Path(d)/'bez'; CLI_PATH.write_text('CLI_VERSION=\"1.1.18\"\\n')",
    "    AUTO_UPDATE_STATE_PATH=Path(d)/'enabled'; AUTO_UPDATE_STATE_PATH.write_text('enabled=1\\n')",
    "    CLI_UPDATE_STATUS_PATH=Path(d)/'status'; CLI_UPDATE_STATUS_PATH.write_text(json.dumps({'currentVersion':'1.1.16','latestVersion':'1.1.18','updateAvailable':True,'state':'available'}))",
    "    AUTO_UPDATE_REQUEST_PATH=Path(d)/'request'",
    "    result=cli_update_payload()",
    "    assert result['currentVersion']=='1.1.18' and not result['updateAvailable'],result",
  ].join("\n");
  const result = spawnSync("python3", ["-c", "import sys; g={'__name__':'test'};exec(sys.stdin.read(),g)"], { input: web+"\n"+py,encoding:"utf8",timeout:10000});
  assert.equal(result.status,0,result.stderr);
});
