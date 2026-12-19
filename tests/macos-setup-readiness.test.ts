import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, readdirSync, existsSync, realpathSync, rmSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { bezMacInstallerScript } from "../src/macos-installer.js";
import { macosPackagedSetupShell } from "../src/macos-packaged-setup.js";

const quote = (value: string) => "'" + value.replaceAll("'", "'\\''") + "'";
const shipped = bezMacInstallerScript("https://example.invalid", "fixture-token");
function shippedFunction(name: string) {
  const start = shipped.indexOf("\n" + name + "() {");
  return start < 0 ? "" : shipped.slice(start, shipped.indexOf("\n}", start) + 2);
}

function rollbackFixture(scenario: string) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "bez-rollback-ready-")));
  const app = join(root, "app"), bin = join(root, "bin"), cliDir = join(root, "cli");
  for (const path of [app, bin, cliDir]) mkdirSync(path, {mode:0o700});
  const source = join(root, "candidate"), cli = join(cliDir, "bez");
  const portProbe = spawnSync("python3", ["-c",
    "import socket; s=socket.socket(); s.bind(('127.0.0.1',0)); print(s.getsockname()[1]); s.close()"],
    { encoding: "utf8", timeout: 3000 });
  assert.equal(portProbe.status, 0, portProbe.stderr);
  const port = portProbe.stdout.trim();
  writeFileSync(cli, "old-client", {mode:0o700});
  writeFileSync(join(app, "config"), "old-config", {mode:0o600});
  writeFileSync(join(app, "state"), "off");
  writeFileSync(source, `#!/bin/bash
set -euo pipefail
printf new-config > "$CONFIG_PATH"
launchctl bootout "$LAUNCH_DOMAIN/$WEB_LABEL"
launchctl bootstrap "$LAUNCH_DOMAIN" "$WEB_PLIST_PATH"
`, { mode: 0o700 });
  writeFileSync(join(root, "fixture-web-server.py"), `import http.server, os, pathlib, time
root=pathlib.Path(os.environ["TEST_ROOT"])
time.sleep(0.8)
class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if os.environ["SCENARIO"] == "stop":
            (root/"STOP.json").write_text("latched fixture")
        self.send_response(200); self.end_headers(); self.wfile.write(b"ready")
    def log_message(self, *args): pass
server=http.server.HTTPServer(("127.0.0.1",int(os.environ["WEB_PORT"])),Handler)
(root/"web-ready").touch()
server.serve_forever()
`);
  writeFileSync(join(bin, "launchctl"), String.raw`#!/usr/bin/python3
import os, pathlib, subprocess, sys
root=pathlib.Path(os.environ["TEST_ROOT"]); args=sys.argv[1:]
with (root/"launch-calls").open("a") as log: log.write(" ".join(args)+"\n")
def child(argv):
    with (root/"child.log").open("ab") as log:
        process=subprocess.Popen(argv,stdin=subprocess.DEVNULL,stdout=log,stderr=log,start_new_session=True)
    with (root/"child-pids").open("a") as pids: pids.write(str(process.pid)+"\n")
if args[0]=="print" and args[-1] in (os.environ["LAUNCH_DOMAIN"]+"/"+os.environ["WEB_PYTHON_LABEL"], os.environ["LAUNCH_DOMAIN"]+"/"+os.environ["WEB_OLD_AUTOHEAL_LABEL"]):
    # This fixture starts with neither legacy job loaded.
    sys.exit(1)
if args[0]=="bootstrap" and args[-1]==os.environ["WEB_PLIST_PATH"]:
    path=root/"web-count"; count=int(path.read_text())+1 if path.exists() else 1; path.write_text(str(count))
    if count==1: sys.exit(70)
    if os.environ["SCENARIO"]!="web-never": child([sys.executable,str(root/"fixture-web-server.py")])
elif args[0]=="bootstrap" and args[-1]==os.environ["TRAY_PLIST_PATH"]:
    if os.environ["SCENARIO"]!="tray-never":
        child([sys.executable,"-c","import os,pathlib,time; time.sleep(1.2); (pathlib.Path(os.environ['TEST_ROOT'])/'tray-ready').touch()"])
elif args[0]=="bootstrap":
    (root/"unexpected-core").touch(); sys.exit(71)
elif args[0]=="print":
    print("state = running" if (root/"tray-ready").exists() else "state = waiting")
sys.exit(0)
`, { mode: 0o700 });
  const variables = {
    HOME: root, BEZ_PYTHON: "/usr/bin/python3", TEST_ROOT: root, SCENARIO: scenario, WEB_PORT: port, CLI_DIR: cliDir, CLI_PATH: cli, APP_DIR: app,
    BASE_CONFIG_PATH: join(app, "base"), CONFIG_PATH: join(app, "config"), STATE_PATH: join(app, "state"),
    PROXY_STATE: join(app, "proxy-state"), PORT_STATE: join(app, "ports"), XRAY_BIN: join(app, "xray"),
    WEB_UI_PATH: join(app, "web"), WEB_LOG_PATH: join(root, "web.log"), TRAY_BIN: join(app, "tray"), TRAY_SOURCE: join(app, "tray.swift"),
    PLIST_PATH: join(app, "core.plist"), WEB_PLIST_PATH: join(app, "web.plist"), TRAY_PLIST_PATH: join(app, "tray.plist"),
    GEO_DIR: join(app, "geo"), LABEL: "fixture.core", WEB_LABEL: "fixture.web", TRAY_LABEL: "fixture.tray",
    WEB_PYTHON_LABEL: "fixture.python", WEB_OLD_AUTOHEAL_LABEL: "fixture.old-autoheal",
    WEB_PYTHON_PLIST_PATH: join(app, "python.plist"),
    WEB_OLD_PYTHON_PLIST_PATH: join(app, "old-python.plist"),
    WEB_OLD_AUTOHEAL_PLIST_PATH: join(app, "old-autoheal.plist"),
    LAUNCH_DOMAIN: "gui/1000", BEZ_SETUP_STAGED_CLI: source, CLI_VERSION: "test", CLI_LATEST_VERSION: "test",
  };
  const fixtures = `
need_macos() { :; }
die() { echo "$*" >&2; exit 1; }
id() { /usr/bin/id "$@"; }
stat() { /usr/bin/id -u; }
installed() { return 0; }
loaded() { return 1; }
web_loaded() { return 0; }
tray_loaded() { return 0; }
system_proxy_active() { return 1; }
restore_proxies() { touch "$TEST_ROOT/unexpected-proxy"; return 1; }
apply_proxies() { touch "$TEST_ROOT/unexpected-proxy"; return 1; }
wait_proxy() { touch "$TEST_ROOT/unexpected-core"; return 1; }
`;
  const isolateStop = (value: string) => value.replaceAll(
    "$HOME/Library/Application Support/BezCanary/STOP.json", "$TEST_ROOT/STOP.json");
  const shell = "set -euo pipefail\n" + Object.entries(variables)
    .map(([key, value]) => "export " + key + "=" + quote(value)).join("\n")
    + "\n" + fixtures + isolateStop(shippedFunction("wait_web") + shippedFunction("wait_tray")
      + "\n" + macosPackagedSetupShell) + "\nsetup_bez\n";
  try {
    const lock = join(app, "runtime.lock");
    const lockWrapper = "import fcntl, os, sys; fd=os.open(sys.argv[1], os.O_RDWR | os.O_CREAT, 0o600); fcntl.flock(fd, fcntl.LOCK_EX); os.set_inheritable(fd,True); os.environ['BEZ_RUNTIME_LOCK_FD']=str(fd); os.execv('/bin/bash',['/bin/bash', *sys.argv[2:]])";
    const result = spawnSync("/usr/bin/python3", ["-c", lockWrapper, lock, "-c", shell, source], {
      encoding: "utf8", timeout: 20_000,
      env: { ...process.env, PATH: bin + ":/usr/bin:/bin", http_proxy: "", https_proxy: "", ALL_PROXY: "", NO_PROXY: "*" },
    });
    assert.equal(result.error, undefined, result.stderr);
    assert.ok(existsSync(join(root, "launch-calls")), `setup never reached launchctl: ${result.stderr}`);
    const ready = spawnSync("/usr/bin/curl", ["-q", "--noproxy", "*", "-fsS", "--max-time", "1",
      "http://127.0.0.1:" + port + "/"], { encoding: "utf8", timeout: 2000 });
    return { ...result, childLog: existsSync(join(root, "child.log")) ? readFileSync(join(root, "child.log"), "utf8") : "", httpReady: ready.status === 0, trayReady: existsSync(join(root, "tray-ready")),
      cli: readFileSync(cli, "utf8"), config: readFileSync(join(app, "config"), "utf8"),
      state: readFileSync(join(app, "state"), "utf8"), backups: readdirSync(cliDir).filter(x => x.startsWith(".bez-setup.")),
      launchCalls: readFileSync(join(root, "launch-calls"), "utf8"), stop: existsSync(join(root, "STOP.json")),
      unexpectedCore: existsSync(join(root, "unexpected-core")), unexpectedProxy: existsSync(join(root, "unexpected-proxy")) };
  } finally {
    const pids = join(root, "child-pids");
    if (existsSync(pids)) for (const line of readFileSync(pids, "utf8").trim().split("\n")) {
      try { process.kill(-Number(line), "SIGTERM"); } catch (error: any) { if (error.code !== "ESRCH") throw error; }
    }
    rmSync(root, { recursive: true, force: true });
  }
}

test("generated rollback from off waits for real HTTP and restored tray before claiming recovery", () => {
  const result = rollbackFixture("delayed");
  assert.equal(result.status, 1, result.stderr);
  assert.equal(result.httpReady, true, "rollback returned before the restored HTTP agent could answer\n" + result.stderr + result.childLog);
  assert.equal(result.trayReady, true, "rollback returned before the restored tray was running");
  assert.match(result.stderr, /previous client and settings restored/);
  assert.equal(result.cli, "old-client");
  assert.equal(result.config, "old-config");
  assert.equal(result.state, "off");
  assert.deepEqual(result.backups, []);
  assert.equal(result.unexpectedCore || result.unexpectedProxy, false);
  assert.equal(result.launchCalls.split("\n").filter(x => x.startsWith("bootstrap") && x.includes("web.plist")).length, 2);
  assert.equal(result.launchCalls.split("\n").filter(x => x.startsWith("bootstrap") && x.includes("tray.plist")).length, 1);
});

test("generated rollback retains evidence and reports failure when restored web or tray never becomes ready", () => {
  for (const scenario of ["web-never", "tray-never"]) {
    const result = rollbackFixture(scenario);
    assert.equal(result.status, 1, result.stderr);
    assert.match(result.stderr, /setup rollback failed/, scenario);
    assert.doesNotMatch(result.stderr, /previous client and settings restored/, scenario);
    assert.equal(result.backups.length, 1, scenario);
    assert.equal(result.cli, "old-client");
    assert.equal(result.config, "old-config");
    assert.equal(result.state, "off");
    assert.equal(result.unexpectedCore || result.unexpectedProxy, false);
  }
});

test("a STOP latch arriving during readiness keeps rollback backups and blocks a restored verdict", () => {
  const result = rollbackFixture("stop");
  assert.equal(result.status, 1, result.stderr);
  assert.equal(result.stop, true);
  assert.equal(result.backups.length, 1);
  assert.match(result.stderr, /setup rollback failed/);
  assert.doesNotMatch(result.stderr, /previous client and settings restored/);
  assert.equal(result.unexpectedCore || result.unexpectedProxy, false);
});
