import test from "node:test";
import assert from "node:assert/strict";
import { access, chown, mkdir, mkdtemp, readFile, rm, stat, writeFile } from "node:fs/promises";
import { spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { bezInstallerCommand, bezMacInstallerScript } from "../src/macos-installer.js";

const base = "https://candidate.invalid";
const grant = "test.short.grant";
const canonical = "test-subscription-key";

// Test the installer in its own shell environment, independent of server startup hooks.
const shellFixtureEnv = { ...process.env, BASH_ENV: "", ENV: "" };

test("the copied command quotes the endpoint, restricts HTTPS and propagates download failures", async () => {
  for (const invalid of ["http://candidate.invalid", "https://bad@candidate.invalid", "https://candidate.invalid/?x=1"]) {
    assert.throws(() => bezInstallerCommand(invalid, grant));
  }
  for (const unsafe of ["quote'attack", "line\nbreak", "", "embedded space"]) {
    assert.throws(() => bezInstallerCommand(base, unsafe));
  }
  const dir = await mkdtemp(join(tmpdir(), "bez-copy-"));
  try {
    // Stop before returning a body. Empty bash input would otherwise yield exit zero.
    await writeFile(join(dir, "curl"), "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$ARG_LOG\"\nexit 22\n", { mode: 0o700 });
    const command = bezInstallerCommand(base + "/path'quoted", grant);
    const log = join(dir, "args");
    const outcome = spawnSync("/bin/bash", ["-c", command], { env: { ...shellFixtureEnv, PATH: dir + ":/usr/bin:/bin", ARG_LOG: log } });
    assert.equal(outcome.status, 22);
    const args = (await readFile(log, "utf8")).trim().split("\n");
    assert.ok(args.includes("Authorization: Bearer " + grant));
    assert.ok(args.includes(base + "/path'quoted/install/bez"));
    assert.ok(args.includes("=https"));
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("the generated one-line installer activates only a fully staged account CLI", async () => {
  const dir = await mkdtemp(join(tmpdir(), "bez-online-install-"));
  const bin = join(dir, "mock-bin");
  const home = join(dir, "user home");
  const path = join(home, ".local/bin/bez");
  const fixtures = { script: join(dir, "bootstrap"), newCli: join(dir, "new-cli") };
  const content = bezMacInstallerScript(base, canonical);
  const isRoot = process.getuid?.() === 0;
  const uid = isRoot ? 65534 : undefined;
  const gid = isRoot ? 65534 : undefined;
  try {
    await mkdir(bin);
    await mkdir(home);
    await writeFile(fixtures.script, content);
    await writeFile(fixtures.newCli, [
      "#!/bin/bash", "# upgrade) upgrade_bez", 'if [[ "$1" == setup-privileges ]]; then printf "setup\\n" >> "$HOME/privilege-calls"; [[ "${FAIL_PRIVILEGES:-no}" != yes ]]; exit $?; fi',
      '[[ "$1" == install && "${BEZ_ONLINE_BOOTSTRAP:-}" == 1 && -s "$HOME/privilege-calls" ]] || exit 99',
      'printf "%s\\n" "$0" > "$HOME/activated"'
    ].join("\n"));
    await writeFile(join(bin,"uname"), "#!/bin/sh\nprintf 'Darwin\\n'\n", { mode: 0o755 });
    await writeFile(join(bin,"curl"), [
      "#!/bin/bash", "set -eu", 'output=""; conf=""; hdr=""',
      'while (($#)); do case "$1" in -H) hdr="$2"; shift 2;; --config) conf="$2"; shift 2;; -o) output="$2"; shift 2;; *) shift;; esac; done',
      'if [[ -z "$output" ]]; then [[ "$hdr" == "Authorization: Bearer test.short.grant" ]] || exit 49; trap "" PIPE; cat "$BOOTSTRAP" || true; exit 0; fi',
      '[[ "$FAIL_STAGE" != yes ]] || exit 22',
      '[[ "$output" != "$HOME/.local/bin/bez" ]] || exit 50',
      "printf 'header = \"Authorization: Bearer test-subscription-key\"\\n' | cmp -s - \"$conf\" || exit 51",
      'cp "$NEW_CLI" "$output"'
    ].join("\n"), { mode: 0o755 });
    if (isRoot) {
      await chown(dir, 65534, 65534);
      await chown(home, 65534, 65534);
    }
    const env = { ...shellFixtureEnv, HOME: home, BOOTSTRAP: fixtures.script, NEW_CLI: fixtures.newCli, PATH: bin + ":/usr/bin:/bin", FAIL_STAGE: "no" };
    const command = bezInstallerCommand(base, grant);
    if (isRoot) {
      const rootRun = spawnSync("/bin/bash", ["-c", command], { env, encoding: "utf8" });
      assert.notEqual(rootRun.status, 0);
      assert.match(rootRun.stderr, /без sudo/);
      await assert.rejects(access(join(home, ".local")));
    }
    const run = (mode: string, fail: string, failPrivileges = "no") => spawnSync("/bin/bash", ["-c", mode], {
      env: { ...env, FAIL_STAGE: fail, FAIL_PRIVILEGES: failPrivileges }, uid, gid, encoding: "utf8", timeout: 15000
    });
    const ok = run(command, "no");
    assert.equal(ok.status, 0, ok.stderr);
    assert.equal((await readFile(join(home, "activated"),"utf8")).trim(), path);
    assert.equal((await stat(path)).mode & 0o777, 0o700);
    assert.equal(await readFile(join(home, "privilege-calls"), "utf8"), "setup\n");
    await rm(join(home, "activated"));
    const denied = run(command, "no", "yes");
    assert.notEqual(denied.status, 0);
    await assert.rejects(access(join(home, "activated")));
    assert.equal(await readFile(join(home, "privilege-calls"), "utf8"), "setup\nsetup\n");
    const previous = await readFile(path, "utf8");
    const failed = run(command, "yes");
    assert.notEqual(failed.status, 0);
    assert.equal(await readFile(path, "utf8"), previous);
    await assert.rejects(access(join(home, "activated")));
    const legacy = run("cat \"$BOOTSTRAP\" | /bin/bash", "no");
    assert.equal(legacy.status, 0, legacy.stderr);
    await assert.rejects(access(join(home, "activated")));
    const profile = await readFile(join(home, ".zprofile"), "utf8");
    assert.equal(profile.split("\n").filter(s => s === 'export PATH="$HOME/.local/bin:$PATH"').length, 1);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("online install enables Smart DNS; ordinary upgrades refresh user components without reinstalling helper", () => {
  const script = bezMacInstallerScript(base, canonical);
  const install = script.slice(script.indexOf("\ninstall_bez() {"), script.indexOf("\nupdate_bez() {"));
  const update = script.slice(script.indexOf("\nupdate_bez() {"), script.indexOf("\nupgrade_bez() {"));
  const setup = [
    "set -euo pipefail", "BEZ_PYTHON=/usr/bin/python3", "APP_DIR=$(mktemp -d)", "trap 'rm -rf \"$APP_DIR\"' EXIT",
    "STATE_PATH=$APP_DIR/state", "BUNDLE_MARKER=$APP_DIR/bundle", "PROXY_STATE=$APP_DIR/proxy-state",
    "AUTO_ROUTE_CACHE=$APP_DIR/cache", "touch \"$AUTO_ROUTE_CACHE\"",
    "AUTO_UPDATE_STATE_PATH=$APP_DIR/auto-update", "auto_update_enabled() { return 0; }", "ensure_auto_update_agent() { echo ENSURE; }",
    "bundle_mode() { return 1; }", "loaded() { return 0; }", "installed() { return 0; }",
    "state_mode() { echo smart; }",
    "setup_privileges() { echo unexpected-setup; return 99; }",
    "for n in need_macos download_xray fetch_config write_plist write_web_plist start_daemon start_web_daemon wait_web start_tray wait_proxy apply_proxies maybe_sync_hosts ensure_xray_version restart_daemon; do eval \"$n() { echo $n; }\"; done",
    "smart_dns_on() { echo smart_dns_on; return \"${DNS_FAIL:-0}\"; }",
    "die() { echo \"$*\" >&2; exit 1; }",
  ].join("\n");
  const invoke = (body: string, command: string) => spawnSync("/bin/bash", ["-c", setup + "\n" + body + "\n" + command], {encoding: "utf8", env: shellFixtureEnv});
  const fresh = invoke(install, "BEZ_ONLINE_BOOTSTRAP=1 install_bez");
  assert.equal(fresh.status, 0, fresh.stderr);
  assert.match(fresh.stdout, /smart_dns_on/);
  assert.doesNotMatch(fresh.stdout, /apply_proxies|maybe_sync_hosts/);
  const failed = invoke(install, "DNS_FAIL=1 BEZ_ONLINE_BOOTSTRAP=1 install_bez");
  assert.notEqual(failed.status, 0);
  assert.doesNotMatch(failed.stdout, /apply_proxies|подключение Smart DNS включены/);
  const legacy = invoke(install, "install_bez");
  assert.equal(legacy.status, 0, legacy.stderr);
  assert.match(legacy.stdout, /apply_proxies/);
  const refreshed = invoke(update, "update_bez");
  assert.equal(refreshed.status, 0, refreshed.stderr);
  for (const component of ["ensure_xray_version", "fetch_config", "write_plist", "restart_daemon", "write_web_plist", "start_web_daemon", "start_tray"]) assert.match(refreshed.stdout, new RegExp(component));
  assert.doesNotMatch(refreshed.stdout, /unexpected-setup|smart_dns_on/);
  assert.match(script, /BEZ_RUST_BIN=.*local\/lib\/bez-rust\/bez/);
  assert.match(script, /smart-dns-health-settings/);
  assert.match(script, /write_tray_app \|\| return 1/);
  assert.match(script, /mv -f "\$tray_stage\/bez-tray" "\$TRAY_BIN"/);
});
