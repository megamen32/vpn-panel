import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, mkdirSync, writeFileSync, chmodSync, symlinkSync, existsSync, readFileSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { macosEarlierDaemonsShell, macosPrivilegeSetupShell, macosPrivilegeRootSetupShell, macosPackageOwnershipRepairShell } from "../src/macos-privileges.js";
import { bezMacInstallerScript, macosPackagePostinstall, macosPackageSetupShell } from "../src/macos-installer.js";
import { macosPackagedSetupShell } from "../src/macos-packaged-setup.js";

// The user triggered setup keeps a placeholder where the package installer
// restores the ownership of the payload it installed.
const OWNERSHIP_REPAIR_PLACEHOLDER = "# package ownership repair runs from the package installer only";

const quote = (value: string) => "'" + value.replaceAll("'", "'\\''") + "'";
function rootHelper() {
  const shell = macosPrivilegeSetupShell("#!/bin/bash\nexit 0\n", ["127.0.0.0/8"]);
  return shell.split("<<'BEZ_HELPER'\n")[1].split("\nBEZ_HELPER\n")[0];
}
function runHelper(scenario: string) {
  const root = mkdtempSync(join(tmpdir(), "bez-runtime-"));
  const library = join(root, "Library");
  const support = join(library, "Application Support", "BezVPN");
  const runtime = join(support, "runtime");
  const broker = join(runtime, "bezvpn-engine"), policy = join(support, "native-xray-policy.json");
  const marker = join(root, "executed");
  mkdirSync(runtime, { recursive: true, mode: 0o755 });
  writeFileSync(policy, JSON.stringify({ schema: "bez.native-xray-policy.v1", ownerUid: 501, bypassCidrs: [] }), { mode: 0o600 });
  const target = scenario === "escape" ? join(root, "external-broker") : join(runtime, "broker-real");
  writeFileSync(target, "#!/bin/bash\nprintf '%s\\n' \"$@\" > " + quote(marker) + "\n", { mode: 0o755 });
  if (scenario === "escape" || scenario === "internal") symlinkSync(target, broker);
  else writeFileSync(broker, readFileSync(target), { mode: 0o755 });
  if (scenario === "nested") chmodSync(runtime, 0o777);
  if (scenario === "executable") chmodSync(broker, 0o777);
  if (scenario === "policy") chmodSync(policy, 0o666);
  const fixtures = String.raw`
id() { if [[ "$1" == -u ]]; then echo 0; else command id "$@"; fi; }
stat() {
  local mode
  mode="$(command stat -c '%a' "@{!#}")" || return 1
  case "$2" in '%u:%Lp') echo "0:$mode" ;; '%u') echo 0 ;; *) return 1 ;; esac
}
find() {
  local args=() value previous=""
  for value in "$@"; do
    if [[ "$previous" == -user && "$value" == 0 ]]; then value=__FIXTURE_UID__; fi
    args+=("$value"); previous="$value"
  done
  command find "@{args[@]}"
}
`.replaceAll("@{", "$" + "{").replaceAll("__FIXTURE_UID__", String(process.getuid!()));
  const script = rootHelper().replaceAll("/Library", library).replaceAll("__BEZ_PROXY_UID__", "501");
  const result = spawnSync("/bin/bash", ["-c", fixtures + "\n" + script, "helper", "native-fd"], { encoding: "utf8" });
  const ran = existsSync(marker), args = ran ? readFileSync(marker, "utf8").trim().split("\n") : [];
  rmSync(root, { recursive: true, force: true });
  return { ...result, ran, args };
}
test("privileged helper rejects writable native files and executable links before execution", () => {
  for (const scenario of ["nested", "executable", "policy", "escape", "internal"]) {
    const result = runHelper(scenario);
    assert.notEqual(result.status, 0, scenario + ": " + result.stderr);
    assert.equal(result.ran, false, scenario + " must not execute an untrusted native broker");
  }
});
test("privileged helper accepts a protected native runtime without an interpreter", () => {
  const result = runHelper("safe");
  assert.equal(result.status, 0, result.stderr);
  assert.equal(result.ran, true);
  assert.deepEqual(result.args, ["lend", "--owner-uid", "501"]);
});
test("package privilege payload shares the canonical helper and validates console identity", () => {
  const shell = macosPrivilegeSetupShell("#!/bin/bash\nexit 0\n", ["127.0.0.0/8"]);
  const inner = shell.split("<<'BEZ_PRIVILEGE_SETUP'\n")[1].split("\nBEZ_PRIVILEGE_SETUP\n")[0];
  const root = macosPrivilegeRootSetupShell("#!/bin/bash\nexit 0\n", ["127.0.0.0/8"]);
  // The package installer may repair the ownership of the payload it installed.
  // The user triggered setup must stay identical apart from that repair.
  const repair = macosPackageOwnershipRepairShell;
  assert.ok(inner.includes(OWNERSHIP_REPAIR_PLACEHOLDER));
  assert.ok(root.endsWith(inner.replace(OWNERSHIP_REPAIR_PLACEHOLDER, () => repair) + "\n"));
  assert.doesNotMatch(root.slice(0, root.indexOf(repair)), /\/usr\/sbin\/chown/);
  assert.match(root, /id -u "\$1"/);
  assert.doesNotMatch(root, /sing-box|singbox/);
  assert.match(root, /bezvpn-engine/);
  assert.equal(spawnSync("/bin/bash", ["-n"], { input: root, encoding: "utf8" }).status, 0);
  const postinstall = macosPackagePostinstall();
  assert.match(postinstall, /stat -f '%Su' \/dev\/console/);
  assert.match(postinstall, /"\$console_uid" -lt 500/);
  assert.match(postinstall, /\/bin\/bash -s -- "\$console_user"/);
  assert.doesNotMatch(postinstall, /sing-box|singbox|version\s*\|/);
  assert.equal(spawnSync("/bin/bash", ["-n"], { input: postinstall, encoding: "utf8" }).status, 0);
});
test("packaged client has a setup entrypoint and uses its selected interpreter in generated shell", () => {
  const cli = bezMacInstallerScript("https://example.invalid", "fixture-token");
  const syntax = spawnSync("/bin/bash", ["-n"], { input: cli, encoding: "utf8" });
  assert.equal(syntax.status, 0, syntax.stderr);
  assert.match(cli, /setup\) setup_bez/);
  assert.match(cli, /bez_package_runtime_trusted "\$BEZ_RUNTIME_DIR"/);
  const rollbackPlist = cli.slice(cli.indexOf("write_web_python_rollback_plist()"), cli.indexOf("\nloaded() {"));
  assert.match(rollbackPlist, /<string>\$BEZ_PYTHON<\/string><string>-B<\/string>/);
  assert.doesNotMatch(cli.slice(cli.indexOf("BEZ_RUNTIME_DIR=")), /(?:^|[; ])python3 -/m);
  assert.doesNotMatch(cli.slice(cli.indexOf("BEZ_RUNTIME_DIR=")), /\/usr\/bin\/python3[ \t]+-/);
});
function setupFixture(scenario: string) {
  const root = mkdtempSync(join(tmpdir(), "bez-setup-"));
  const app = join(root, "app"), cliDir = join(root, "bin");
  mkdirSync(app); mkdirSync(cliDir);
  const source = join(root, "candidate"), cli = join(cliDir, "bez"), config = join(app, "config"), state = join(app, "state");
  writeFileSync(source, String.raw`#!/bin/bash
printf '%s|%s|%s\n' "$1" "@{BEZ_ONLINE_BOOTSTRAP:-unset}" "@{BEZ_SETUP_APPLY:-unset}" > "$TEST_ROOT/calls"
printf new-config > "$TEST_ROOT/app/config"
if [[ "$1" == install ]]; then printf global > "$TEST_ROOT/app/state"; fi
case "$SCENARIO" in failed|rollback-failed|failed-global|failed-foreign) exit 7 ;; esac
`.replaceAll("@{", "$" + "{"), { mode: 0o700 });
  writeFileSync(cli, "old-client");
  writeFileSync(config, "old-config");
  writeFileSync(state, "all");
  if (scenario === "failed-global" || scenario === "failed-foreign") writeFileSync(join(app, "proxy-state"), "old-proxy");
  const env = {
    CLI_DIR: cliDir, CLI_PATH: cli, APP_DIR: app, BASE_CONFIG_PATH: join(app, "base"), CONFIG_PATH: config,
    STATE_PATH: state, PROXY_STATE: join(app, "proxy-state"), PORT_STATE: join(app, "ports"), XRAY_BIN: join(app, "xray"), WEB_UI_PATH: join(app, "web"),
    TRAY_BIN: join(app, "tray"), TRAY_SOURCE: join(app, "tray.swift"), PLIST_PATH: join(app, "xray.plist"),
    WEB_PLIST_PATH: join(app, "web.plist"), TRAY_PLIST_PATH: join(app, "tray.plist"), GEO_DIR: join(app, "geo"),
    LABEL: "xray", WEB_LABEL: "web", TRAY_LABEL: "tray", LAUNCH_DOMAIN: "gui/1000",
    BEZ_SETUP_STAGED_CLI: source, CLI_VERSION: "test", CLI_LATEST_VERSION: scenario === "wrong-version" ? "other" : "test",
    TEST_ROOT: root, SCENARIO: scenario,
  };
  const assignments = Object.entries(env).map(([k, v]) => "export " + k + "=" + quote(v)).join("\n");
  const funcs = String.raw`
need_macos() { :; }
die() { echo "$*" >&2; exit 1; }
id() { echo 1000; }
stat() { echo 1000; }
installed() { [[ "$SCENARIO" != fresh ]]; }
loaded() { [[ "$SCENARIO" == failed-global || "$SCENARIO" == failed-foreign ]]; }
web_loaded() { return 1; }
tray_loaded() { return 1; }
restore_proxies() { :; }
system_proxy_active() { [[ "$SCENARIO" == failed-global ]]; }
read_ports() { :; }
apply_proxies() { cp "$PROXY_STATE" "$TEST_ROOT/restored-proxy"; }
launchctl() { :; }
wait_proxy() { :; }
activate_native_cli() {
  printf '%s|%s' "$(cat "$CONFIG_PATH")" "$(cat "$STATE_PATH")" > "$TEST_ROOT/native-activation"
  [[ "$SCENARIO" != activation-failed ]]
}
cp() {
  if [[ "$SCENARIO" == rollback-failed && "$2" == *"/file-"* && "@{!#}" == "$CONFIG_PATH" ]]; then return 1; fi
  command cp "$@"
}
`.replaceAll("@{", "$" + "{");
  const result = spawnSync("/bin/bash", ["-c", "set -euo pipefail\n" + assignments + "\n" + funcs + "\n" + macosPackagedSetupShell + "\nsetup_bez", source], { encoding: "utf8" });
  const details = { ...result, nativeActivation: existsSync(join(root, "native-activation")) ? readFileSync(join(root, "native-activation"), "utf8") : "", restoredProxy: existsSync(join(root, "restored-proxy")) ? readFileSync(join(root, "restored-proxy"), "utf8") : "", cli: readFileSync(cli, "utf8"), config: readFileSync(config, "utf8"), state: readFileSync(state, "utf8"), calls: existsSync(join(root, "calls")) ? readFileSync(join(root, "calls"), "utf8").trim() : "", backups: readdirSync(cliDir).filter(x => x.startsWith(".bez-setup.")) };
  rmSync(root, { recursive: true, force: true });
  return details;
}
test("setup updates existing state and uses Global on a fresh install", () => {
  const existing = setupFixture("existing");
  assert.equal(existing.status, 0, existing.stderr);
  assert.equal(existing.calls, "update|unset|1");
  assert.equal(existing.state, "all");
  assert.equal(existing.nativeActivation, "new-config|all");
  assert.deepEqual(existing.backups, []);
  const fresh = setupFixture("fresh");
  assert.equal(fresh.status, 0, fresh.stderr);
  assert.equal(fresh.calls, "install|0|1");
  assert.equal(fresh.state, "global");
  assert.equal(fresh.nativeActivation, "new-config|global");
});
test("failed setup restores previous CLI and config and retains evidence if rollback fails", () => {
  const restored = setupFixture("failed");
  assert.notEqual(restored.status, 0);
  assert.equal(restored.cli, "old-client");
  assert.equal(restored.config, "old-config");
  assert.equal(restored.state, "all");
  assert.deepEqual(restored.backups, []);
  assert.equal(restored.nativeActivation, "");
  const activationFailed = setupFixture("activation-failed");
  assert.notEqual(activationFailed.status, 0);
  assert.equal(activationFailed.nativeActivation, "new-config|all");
  assert.equal(activationFailed.cli, "old-client");
  assert.equal(activationFailed.config, "old-config");
  assert.equal(activationFailed.state, "all");
  assert.deepEqual(activationFailed.backups, []);
  const failed = setupFixture("rollback-failed");
  assert.notEqual(failed.status, 0);
  assert.equal(failed.cli, "old-client");
  assert.match(failed.stderr, /rollback failed/);
  assert.equal(failed.backups.length, 1);
});
test("setup version mismatch is rejected before replacing the CLI", () => {
  const result = setupFixture("wrong-version");
  assert.notEqual(result.status, 0);
  assert.equal(result.cli, "old-client");
  assert.equal(result.config, "old-config");
  assert.equal(result.calls, "");
});

test("package postinstall binds only a verified logged-in console account", () => {
  const generated = macosPackagePostinstall();
  const start = generated.indexOf("\n", generated.indexOf("<<'BEZ_PACKAGE_PRIVILEGES'")) + 1;
  const end = generated.lastIndexOf("\nBEZ_PACKAGE_PRIVILEGES");
  const wrapper = (generated.slice(0, start) + "printf 'bound:%s' \"$1\"\n" + generated.slice(end))
    .replaceAll("/usr/bin/stat", "fixture_stat").replaceAll("/usr/bin/id", "fixture_id");
  for (const [user, uid, bound] of [["root", "0", false], ["loginwindow", "0", false], ["", "", false], ["_mbsetupuser", "248", false], ["alice", "501", true], ["unknown", "", false]]) {
    const stubs = "fixture_stat() { printf '%s' " + quote(user as string) + "; }\n"
      + "fixture_id() { if [[ $# == 1 ]]; then echo 0; else printf '%s' " + quote(uid as string) + "; fi; }\n";
    const result = spawnSync("/bin/bash", ["-c", stubs + wrapper], { encoding: "utf8" });
    assert.equal(result.status, 0, result.stderr);
    assert.equal(result.stdout.includes("bound:"), bound, String(user));
    if (bound) assert.ok(result.stdout.endsWith("bound:alice"));
  }
});

test("failed setup reapplies only a system proxy that was active and owned before setup", () => {
  const owned = setupFixture("failed-global");
  assert.notEqual(owned.status, 0);
  assert.equal(owned.restoredProxy, "old-proxy", owned.stderr);
  const foreign = setupFixture("failed-foreign");
  assert.notEqual(foreign.status, 0);
  assert.equal(foreign.restoredProxy, "", foreign.stderr);
});

test("setup acquires the runtime lock and re-executes the staged candidate before replacing an old CLI", () => {
  const root = mkdtempSync(join(tmpdir(), "bez-setup-lock-"));
  try {
    const source = join(root, "candidate");
    const marker = join(root, "invocation");
    writeFileSync(source, "#!/bin/bash\nprintf '%s|%s' \"$0\" \"$1\" > " + quote(marker) + "\n[[ -e /dev/fd/$BEZ_RUNTIME_LOCK_FD ]]\n");
    const cli = bezMacInstallerScript("https://example.invalid", "fixture-token");
    const start = cli.indexOf('if [[ "$0" == "$CLI_PATH" ||');
    const lock = cli.slice(start, cli.indexOf("\ncommand=help", start));
    assert.ok(start > 0);
    const fixture = "set -euo pipefail\nAPP_DIR=" + quote(root) + "\nCLI_PATH=" + quote(join(root, "missing-cli"))
      + "\nBEZ_PYTHON=/usr/bin/python3\nunset BEZ_RUNTIME_LOCK_FD\n";
    const result = spawnSync("/bin/bash", ["-c", fixture + lock, source, "setup"], { encoding: "utf8" });
    assert.equal(result.status, 0, result.stderr);
    assert.equal(readFileSync(marker, "utf8"), source + "|setup");
  } finally { rmSync(root, { recursive: true, force: true }); }
});


test("the package sets the client up as the person at the computer; the repair of rights does not", () => {
  const site = "https://vpn.example";
  const packaged = macosPackagePostinstall({ site }), repair = macosPackagePostinstall();
  assert.ok(packaged.endsWith(macosPackageSetupShell(site)));
  assert.doesNotMatch(repair, /setup --package/);
  assert.match(packaged, /\/bin\/rm -f .*zz-bez-vpn/);
  assert.doesNotMatch(repair, /zz-bez-vpn/);
  assert.equal(spawnSync("/bin/bash", ["-n"], { input: packaged, encoding: "utf8" }).status, 0);
  for (const scenario of ["first", "after Bez.app", "another Bez.app", "the client fails"]) {
    const root = mkdtempSync(join(tmpdir(), "bez-package-setup-"));
    try {
      const tools = join(root, "tools"), calls = join(root, "calls"), applications = join(root, "Applications");
      const earlier = join(applications, "Bez.app");
      const system = ["private/etc/sudoers.d/zz-bez-vpn", "Library/PrivilegedHelperTools/com.bezrabotnyi.bez"].map(file => join(root, file));
      for (const file of system) {
        mkdirSync(join(file, ".."), { recursive: true });
        writeFileSync(file, "of 1.4");
      }
      mkdirSync(tools);
      if (scenario.endsWith("Bez.app")) {
        mkdirSync(join(earlier, "Contents"), { recursive: true });
        writeFileSync(join(earlier, "Contents/Info.plist"), scenario === "after Bez.app" ? "com.bezrabotnyi.bez.setup" : "org.example.bez");
      }
      const fake = (name: string, body: string) => {
        writeFileSync(join(tools, name), "#!/bin/bash\n" + body, { mode: 0o755 });
        return join(tools, name);
      };
      const shell = macosPackageSetupShell(site, {
        launchctl: fake("launchctl", 'echo "launchctl $1 $2" >> ' + quote(calls) + '\nexec "$' + '{@:3}"\n'),
        sudo: fake("sudo", 'echo "sudo $1 $2 $3" >> ' + quote(calls) + '\nexec "$' + '{@:4}"\n'),
        client: fake("it's the client", 'printf "%s\\n" "$@" >> ' + quote(calls) + "\nexit " + (scenario === "the client fails" ? 1 : 0) + "\n"),
        applications,
        root,
      });
      const file = "/Users/one/Загрузки/BezVPN-AAAA-BBBB-CCCC-DDDD (1).pkg";
      const run = spawnSync("/bin/bash", ["-c", "set -euo pipefail\nconsole_user=one\nconsole_uid=501\n" + shell, "postinstall", file], { encoding: "utf8" });
      assert.equal(run.status, 0, scenario + ": " + run.stderr);
      assert.equal(readFileSync(calls, "utf8"), ["launchctl asuser 501", "sudo -u one -H", "setup", "--package", file, site, ""].join("\n"));
      assert.equal(existsSync(earlier), scenario === "another Bez.app");
      // The earlier client goes on working until the new one is there.
      for (const file of system) assert.equal(existsSync(file), scenario === "the client fails", scenario);
      assert.equal(/open BezVPN from Applications/.test(run.stdout), scenario === "the client fails");
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  }
});

test("the system services of 1.4 go on under their new names", () => {
  const root = mkdtempSync(join(tmpdir(), "bez-daemons-"));
  try {
    const tools = join(root, "tools"), daemons = join(root, "daemons"), calls = join(root, "calls"), loaded = join(root, "loaded");
    for (const folder of [tools, daemons, loaded]) mkdirSync(folder);
    const fake = (name: string, body: string) => {
      writeFileSync(join(tools, name), "#!/bin/bash\n" + body, { mode: 0o755 });
      return join(tools, name);
    };
    const launchctl = fake("launchctl", `cd ${quote(loaded)}
case $1 in
  print) [[ -e "$(basename "$2")" ]] ;;
  bootout) echo "stop $(basename "$2")" >> ${quote(calls)}; rm "$(basename "$2")" ;;
  bootstrap) echo "start $(basename "$3" .plist)" >> ${quote(calls)}; touch "$(basename "$3" .plist)" ;;
esac
`);
    // A description is one word in a line here: the label and then the program.
    const plutil = fake("plutil", `case "$1 $2" in
  "-replace Label") sed -i.bak "1s|.*|$4|" "$5" ;;
  "-extract ProgramArguments.0") sed -n 2p "$6" ;;
  "-replace ProgramArguments.0") sed -i.bak "2s|.*|$4|" "$5" ;;
esac
`);
    const old = (name: string, program: string, runs: boolean) => {
      writeFileSync(join(daemons, name + ".plist"), name + "\n" + program + "\n");
      if (runs) writeFileSync(join(loaded, name), "");
    };
    const written = (name: string) => readFileSync(join(daemons, name + ".plist"), "utf8");
    const run = () => {
      rmSync(calls, { force: true });
      const done = spawnSync("/bin/bash", ["-c", "set -euo pipefail\nsupport='/the support'\n" + macosEarlierDaemonsShell({ daemons, launchctl, plutil })], { encoding: "utf8" });
      assert.equal(done.status, 0, done.stderr);
      return existsSync(calls) ? readFileSync(calls, "utf8").trim().split("\n") : [];
    };
    assert.deepEqual(run(), []);
    old("com.bezrabotnyi.bez-smart-dns", "/the support/sing-box", true);
    old("com.bezrabotnyi.bez-smart-dns.health", "/the support/runtime/bez-native-dns", true);
    old("com.bezrabotnyi.bez-vpn", "/the support/sing-box", false);
    assert.deepEqual(run(), [
      "stop com.bezrabotnyi.bez-smart-dns.health", "stop com.bezrabotnyi.bez-smart-dns",
      "start com.bezrabotnyi.bezvpn-smart-dns", "start com.bezrabotnyi.bezvpn-smart-dns.health",
    ]);
    assert.equal(written("com.bezrabotnyi.bezvpn-smart-dns"), "com.bezrabotnyi.bezvpn-smart-dns\n/the support/sing-box\n");
    assert.equal(written("com.bezrabotnyi.bezvpn-smart-dns.health"), "com.bezrabotnyi.bezvpn-smart-dns.health\n/the support/runtime/bezvpn-dns\n");
    assert.equal(written("com.bezrabotnyi.bezvpn-tunnel"), "com.bezrabotnyi.bezvpn-tunnel\n/the support/sing-box\n");
    assert.ok(!existsSync(join(daemons, "com.bezrabotnyi.bez-smart-dns.plist")));
    assert.deepEqual(run(), [], "nothing is left to rename");
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
