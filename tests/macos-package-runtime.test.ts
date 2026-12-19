import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, mkdirSync, writeFileSync, chmodSync, symlinkSync, existsSync, readFileSync, readlinkSync, realpathSync, lstatSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { macosPrivilegeSetupShell, macosPrivilegeRootSetupShell, macosPackageOwnershipRepairShell } from "../src/macos-privileges.js";
import { bezMacInstallerScript, macosPackagePostinstall } from "../src/macos-installer.js";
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
  const broker = join(runtime, "bez-native-xray"), policy = join(support, "native-xray-policy.json");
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
  assert.match(root, /support\/runtime\/sing-box/);
  assert.equal(spawnSync("/bin/bash", ["-n"], { input: root, encoding: "utf8" }).status, 0);
  const postinstall = macosPackagePostinstall();
  assert.match(postinstall, /stat -f '%Su' \/dev\/console/);
  assert.match(postinstall, /"\$console_uid" -lt 500/);
  assert.match(postinstall, /\/bin\/bash -s -- "\$console_user"/);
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
  const root = mkdtempSync(join(realpathSync(tmpdir()), "bez-setup-"));
  const app = join(root, "app"), cliDir = join(root, "bin");
  mkdirSync(app, { mode: 0o700 }); mkdirSync(cliDir, { mode: 0o700 });
  const recoveryFiles = {
    WEB_PYTHON_PLIST_PATH: join(app, "python-recovery.plist"),
    WEB_OLD_PYTHON_PLIST_PATH: join(root, "old-python.plist"),
    WEB_OLD_AUTOHEAL_PLIST_PATH: join(root, "old-autoheal.plist"),
    PYTHON_ARCHIVE: join(app, "com.bezrabotnyi.bez-web-python.previous.plist"),
    AUTOHEAL_ARCHIVE: join(app, "com.bezrabotnyi.bez-rust-autoheal.previous.plist"),
  };
  if (scenario === "failed-migration") {
    for (const [name, path] of Object.entries(recoveryFiles)) {
      if (name !== "AUTOHEAL_ARCHIVE") writeFileSync(path, "old-" + name);
    }
    writeFileSync(join(app, "proxy-state"), "old-proxy");
    writeFileSync(join(app, "xray.plist"), "old-xray-plist");
  }
  const source = join(root, "candidate"), cli = join(cliDir, "bez"), config = join(app, "config"), state = join(app, "state");
  writeFileSync(source, String.raw`#!/bin/bash
printf '%s|%s|%s\n' "$1" "@{BEZ_ONLINE_BOOTSTRAP:-unset}" "@{BEZ_SETUP_APPLY:-unset}" > "$TEST_ROOT/calls"
if [[ "$SCENARIO" == interrupted ]]; then
  eval "$TEST_SETUP_WRITES"
  printf new-config > "$TEST_ROOT/app/.config-owned"
  chmod 600 "$TEST_ROOT/app/.config-owned"
  setup_replace_managed "$TEST_ROOT/app/.config-owned" "$CONFIG_PATH" || exit 9
  printf new-web > "$TEST_ROOT/app/.web-owned"
  chmod 600 "$TEST_ROOT/app/.web-owned"
  setup_replace_managed "$TEST_ROOT/app/.web-owned" "$WEB_PLIST_PATH" || exit 9
else
  printf new-config > "$TEST_ROOT/app/config"
fi
if [[ "$1" == install ]]; then printf global > "$TEST_ROOT/app/state"; fi
if [[ "$SCENARIO" == failed-migration ]]; then
  printf new-recovery > "$WEB_PYTHON_PLIST_PATH"
  mv -f "$WEB_OLD_PYTHON_PLIST_PATH" "$PYTHON_ARCHIVE"
  mv -f "$WEB_OLD_AUTOHEAL_PLIST_PATH" "$AUTOHEAL_ARCHIVE"
  printf new-proxy > "$PROXY_STATE"
  printf new-xray > "$PLIST_PATH"
fi
if [[ "$SCENARIO" == interrupted ]]; then
  kill -KILL "$PPID"
  exit 7
fi
case "$SCENARIO" in failed-linked-launcher|failed-migration|failed|rollback-failed|failed-global|failed-foreign) exit 7 ;; esac
`.replaceAll("@{", "$" + "{"), { mode: 0o700 });
  if (scenario === "interrupted" || scenario === "failed-linked-launcher") {
    const prior = join(cliDir, "previous-bez");
    writeFileSync(prior, "old-linked-client");
    symlinkSync("./previous-bez", cli);
    const runtime = join(root, ".local/lib/bez-rust");
    mkdirSync(runtime, { recursive: true });
    symlinkSync("releases/old-macos-x64", join(runtime, "current"));
  } else {
    writeFileSync(cli, "old-client", { mode: 0o700 });
  }
  writeFileSync(config, "old-config", { mode: 0o600 });
  writeFileSync(state, "all");
  if (scenario === "failed-global" || scenario === "failed-foreign") writeFileSync(join(app, "proxy-state"), "old-proxy");
  const env = {
    CLI_DIR: cliDir, CLI_PATH: cli, APP_DIR: app, BASE_CONFIG_PATH: join(app, "base"), CONFIG_PATH: config,
    STATE_PATH: state, PROXY_STATE: join(app, "proxy-state"), PORT_STATE: join(app, "ports"), XRAY_BIN: join(app, "xray"), WEB_UI_PATH: join(app, "web"),
    TRAY_BIN: join(app, "tray"), TRAY_SOURCE: join(app, "tray.swift"), PLIST_PATH: join(app, "xray.plist"),
    WEB_PLIST_PATH: join(app, "web.plist"), TRAY_PLIST_PATH: join(app, "tray.plist"), GEO_DIR: join(app, "geo"),
    LABEL: "xray", WEB_LABEL: "web", TRAY_LABEL: "tray", LAUNCH_DOMAIN: "gui/1000",
    BEZ_SETUP_STAGED_CLI: source, CLI_VERSION: "test", CLI_LATEST_VERSION: scenario === "wrong-version" ? "other" : "test",
    WEB_PYTHON_LABEL: "old-python", WEB_OLD_AUTOHEAL_LABEL: "old-autoheal",
    ...recoveryFiles,
    HOME: root, TEST_ROOT: root, SCENARIO: scenario, BEZ_PYTHON: "/usr/bin/python3",
    TEST_SETUP_WRITES: macosPackagedSetupShell.slice(0, macosPackagedSetupShell.indexOf("\nsetup_bez()")),
  };
  const assignments = Object.entries(env).map(([k, v]) => "export " + k + "=" + quote(v)).join("\n");
  const funcs = String.raw`
need_macos() { :; }
die() { echo "$*" >&2; exit 1; }
id() { /usr/bin/id "$@"; }
stat() { /usr/bin/id -u; }
installed() { [[ "$SCENARIO" != fresh ]]; }
loaded() { [[ "$SCENARIO" == failed-global || "$SCENARIO" == failed-foreign || "$SCENARIO" == failed-migration ]]; }
web_loaded() { return 1; }
tray_loaded() { return 1; }
restore_proxies() { :; }
system_proxy_active() { [[ "$SCENARIO" == failed-global || "$SCENARIO" == failed-migration ]]; }
read_ports() { :; }
apply_proxies() { cp "$PROXY_STATE" "$TEST_ROOT/restored-proxy"; }
launchctl() {
  if [[ "$1" == print ]]; then
    [[ "$SCENARIO" == failed-migration && ! -e "$TEST_ROOT/calls" && ( "$2" == */old-python || "$2" == */old-autoheal ) ]]
  elif [[ "$1" == bootstrap ]]; then
    printf '%s|%s
' "$3" "$(cat "$3")" >> "$TEST_ROOT/restored-jobs"
  fi
}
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
  const lock = join(app, "runtime.lock");
  const wrapper = "import fcntl, os, sys; fd=os.open(sys.argv[1], os.O_RDWR | os.O_CREAT, 0o600); fcntl.flock(fd, fcntl.LOCK_EX); os.set_inheritable(fd,True); os.environ['BEZ_RUNTIME_LOCK_FD']=str(fd); os.execv('/bin/bash',['/bin/bash', *sys.argv[2:]])";
  const result = spawnSync("/usr/bin/python3", ["-c", wrapper, lock, "-c", "set -euo pipefail\n" + assignments + "\n" + funcs + "\n" + macosPackagedSetupShell + "\nsetup_bez", source], { encoding: "utf8" });
  const details = { ...result, nativeActivation: existsSync(join(root, "native-activation")) ? readFileSync(join(root, "native-activation"), "utf8") : "", restoredProxy: existsSync(join(root, "restored-proxy")) ? readFileSync(join(root, "restored-proxy"), "utf8") : "", cli: readFileSync(cli, "utf8"), config: readFileSync(config, "utf8"), state: readFileSync(state, "utf8"), calls: existsSync(join(root, "calls")) ? readFileSync(join(root, "calls"), "utf8").trim() : "", backups: readdirSync(cliDir).filter(x => x.startsWith(".bez-setup.")) };
  const recovery = Object.fromEntries(Object.entries(recoveryFiles).map(([name, path]) =>
    [name, existsSync(path) ? readFileSync(path, "utf8") : null]));
  const jobs = join(root, "restored-jobs");
  const restoredJobs = existsSync(jobs) ? readFileSync(jobs, "utf8").trimEnd().split("\n")
    .map(line => line.replace(root + "/", "")) : [];
  const restoredLauncherLink = lstatSync(cli).isSymbolicLink() ? readlinkSync(cli) : null;
  const stage = details.backups[0] ? join(cliDir, details.backups[0]) : null;
  const receipt = stage ? join(stage, "preimage-v1") : null;
  const preimage = receipt && existsSync(receipt) ? readFileSync(receipt, "utf8").split(String.fromCharCode(0)) : [];
  const savedLauncher = stage ? join(stage, "file-0") : null;
  const savedLauncherLink = savedLauncher && lstatSync(savedLauncher, { throwIfNoEntry: false })?.isSymbolicLink() ? readlinkSync(savedLauncher) : null;
  let afterReplay = null;
  if (scenario === "interrupted" && receipt && existsSync(receipt)) {
    const stop = join(root, "Library/Application Support/BezCanary/STOP.json");
    mkdirSync(join(root, "Library/Application Support/BezCanary"), { recursive: true, mode: 0o700 });
    writeFileSync(stop, "external STOP", { mode: 0o600 });
    const sha = createHash("sha256").update(readFileSync(receipt)).digest("hex");
    const result = spawnSync("/bin/bash", ["-c", "set -euo pipefail\n" + assignments + "\n" + macosPackagedSetupShell + '\nsetup_recover_files "$1" "$2"', "recovery", details.backups[0], sha], { encoding: "utf8" });
    afterReplay = {status:result.status, stderr:result.stderr, stdout:result.stdout,
      launcher:lstatSync(cli).isSymbolicLink() ? readlinkSync(cli) : null,
      config:readFileSync(config,"utf8"), web:existsSync(join(app,"web.plist")), stop:readFileSync(stop,"utf8")};
  }
  rmSync(root, { recursive: true, force: true });
  return { ...details, recovery, restoredJobs, preimage, savedLauncherLink, restoredLauncherLink, afterReplay };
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
test("failed setup restores migrated recovery plists, previously loaded agents and proxy preimage", () => {
  const result = setupFixture("failed-migration");
  assert.notEqual(result.status, 0);
  assert.equal(result.cli, "old-client");
  assert.equal(result.config, "old-config");
  assert.equal(result.restoredProxy, "old-proxy");
  assert.deepEqual(result.recovery, {
    WEB_PYTHON_PLIST_PATH: "old-WEB_PYTHON_PLIST_PATH",
    WEB_OLD_PYTHON_PLIST_PATH: "old-WEB_OLD_PYTHON_PLIST_PATH",
    WEB_OLD_AUTOHEAL_PLIST_PATH: "old-WEB_OLD_AUTOHEAL_PLIST_PATH",
    PYTHON_ARCHIVE: "old-PYTHON_ARCHIVE",
    AUTOHEAL_ARCHIVE: null,
  });
  assert.deepEqual(result.restoredJobs, [
    "app/xray.plist|old-xray-plist",
    "old-python.plist|old-WEB_OLD_PYTHON_PLIST_PATH",
    "old-autoheal.plist|old-WEB_OLD_AUTOHEAL_PLIST_PATH",
  ]);
  assert.deepEqual(result.backups, []);
});
test("setup rollback restores the original native launcher link instead of its target bytes",()=>{
  const result = setupFixture("failed-linked-launcher");
  assert.notEqual(result.status, 0);
  assert.equal(result.restoredLauncherLink, "./previous-bez");
  assert.equal(result.cli, "old-linked-client");
  assert.deepEqual(result.backups, []);
});

test("a killed setup leaves previous launcher, runtime pointer and app recovery evidence",()=>{
  const result = setupFixture("interrupted");
  assert.notEqual(result.status, 0);
  assert.match(result.cli, /^#!\/bin\/bash/);
  assert.equal(result.config, "new-config");
  assert.equal(result.backups.length, 1);
  assert.equal(result.savedLauncherLink, "./previous-bez");
  const [schema,uid,candidateSha,installed,xray,web,tray,python,autoheal,global,runtimeKind,runtimeTarget,...rows] = result.preimage;
  assert.equal(schema, "bez.setup.preimage.v1");
  assert.equal(uid, String(process.getuid!()));
  assert.match(candidateSha, /^[a-f0-9]{64}$/);
  assert.deepEqual([installed,xray,web,tray,python,autoheal,global], ["1","0","0","0","0","0","0"]);
  assert.deepEqual([runtimeKind,runtimeTarget], ["symlink","releases/old-macos-x64"]);
  assert.deepEqual(rows.slice(0,2), ["link","./previous-bez"]);
  assert.ok(rows.some(x=>/^[a-f0-9]{64}$/.test(x)));
  assert.equal(result.afterReplay?.status,0,result.afterReplay?.stderr);
  const proof=JSON.parse(result.afterReplay!.stdout);
  assert.equal(proof.restored,3);
  assert.equal(proof.servicesRestarted,false);
  assert.equal(result.afterReplay?.launcher,"./previous-bez");
  assert.equal(result.afterReplay?.config,"old-config");
  assert.equal(result.afterReplay?.web,false);
  assert.equal(result.afterReplay?.stop,"external STOP");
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
