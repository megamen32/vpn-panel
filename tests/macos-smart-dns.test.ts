import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmod, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { macosSmartDnsController } from "../src/macos-smart-dns.js";

function verifyController(verify: string, environment: NodeJS.ProcessEnv = {}): void {
  const result = spawnSync("python3", ["-c", 'import sys; namespace = {"__name__": "test"}; exec(sys.stdin.read(), namespace)'], {
    input: macosSmartDnsController + "\n" + verify,
    encoding: "utf8",
    env: { ...process.env, ...environment },
  });
  assert.equal(result.status, 0, result.stderr);
}

test("Smart DNS adapter prefers the installed Rust compiler", async () => {
  const directory = await mkdtemp(join(tmpdir(), "bez-smart-dns-rust-"));
  const binary = join(directory, "bez");
  await writeFile(binary, `#!/bin/sh
cat <<'JSON'
{"inbounds":[{"listen_port":28153}],"dns":{"rules":[{}, {"answer":["*. 5 IN A 203.0.113.1"]}]},"route":{}}
JSON
`);
  await chmod(binary, 0o755);
  try {
  verifyController(`
config = make_config([["proxy", ["example"], ["openai.com"]]])
assert config["inbounds"][0]["listen_port"] == 28153
assert config["dns"]["rules"][1]["answer"] == ["*. 5 IN A 203.0.113.1"]
`, { BEZ_RUST_BIN: binary });
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test("Smart DNS preserves rule order and sends only selected web domains to Xray", () => {
  verifyController(`
config = make_config([
    ["direct", [], ["direct.example"]],
    ["proxy", ["example"], ["openai.com"]],
    ["block", [], ["blocked.invalid"]],
])
rules = config["dns"]["rules"]
assert rules[1] == {"domain": ["direct.example"], "action": "route", "server": "upstream"}
assert rules[2]["domain"] == ["example", "openai.com"]
assert rules[2]["answer"] == ["*. 5 IN A 203.0.113.1"]
assert rules[3]["domain_suffix"] == ["example"] and rules[3]["server"] == "virtual"
assert rules[4]["action"] == "predefined" and "answer" not in rules[4]
assert rules[5]["rcode"] == "NXDOMAIN"
assert config["dns"]["final"] == "upstream"
assert config["inbounds"][0]["listen"] == LOCAL and config["inbounds"][0]["listen_port"] == 28153
routes = config["route"]["rules"]
assert [r["override_address"] for r in routes if "override_address" in r] == ["example", "openai.com"]
assert routes[-1]["action"] == "reject"
assert not any(item.get("listen_port") in (80,443) for item in config["inbounds"])
`);
});

test("Smart DNS rolls back USB DNS when macOS does not switch resolvers", () => {
  verifyController(`
from types import SimpleNamespace

with tempfile.TemporaryDirectory() as directory:
    SUPPORT = Path(directory)
    PLIST = SUPPORT / "test.plist"
    CONFIG = SUPPORT / "dns.json"
    SNAPSHOT = SUPPORT / "saved-dns.plist"
    active_dns = {"iPhone USB USB": [], "Wi-Fi": ["10.77.0.10"]}
    calls = []

    def run(*args, **kwargs):
        calls.append(args)
        return SimpleNamespace(returncode=0)

    def change_preferences(action):
        if action == "apply":
            SNAPSHOT.write_bytes(plistlib.dumps(active_dns))
            active_dns["iPhone USB USB"] = [LOCAL]
            return
        active_dns.update(plistlib.loads(SNAPSHOT.read_bytes()))

    dig = lambda name, *options: [LOCAL if name == PROBE else "203.0.113.4"]

    system_dns_applied = lambda: False
    time.sleep = lambda seconds: None
    subprocess.run = lambda *args, **kwargs: SimpleNamespace(stdout=' * (Connected) UUID VPN (bundle) "V2BOX"', returncode=0)
    verify_site_route = lambda: None
    try:
        enable_dns([])
        raise AssertionError("activation should fail")
    except RuntimeError as error:
        assert "Выключите V2BOX" in str(error), str(error)

    assert active_dns == {"iPhone USB USB": [], "Wi-Fi": ["10.77.0.10"]}
    assert ("/bin/bash", str(SUPPORT / "hosts"), "resume") in calls
    assert (LAUNCHCTL, "bootout", SERVICE) in calls
    assert not (SNAPSHOT.exists() or PLIST.exists() or CONFIG.exists())
`);
});

test("a scoped resolver suspends and restores managed hosts with the actual primary resolver", () => {
  verifyController(`
with tempfile.TemporaryDirectory() as directory:
    SUPPORT = Path(directory)
    SNAPSHOT = SUPPORT / "dns.plist"
    PLIST = SUPPORT / "daemon.plist"
    PLIST.touch()
    SNAPSHOT.write_bytes(plistlib.dumps({"USB": {}}))
    original = ["old managed IP"]
    hosts = original.copy()
    primary = True
    actions = []
    def run(*args, **kwargs):
        action = args[-1]
        assert args[:2] == ("/bin/bash", str(SUPPORT / "hosts"))
        actions.append(action)
        if action == "suspend":
            (SUPPORT / "smart-dns-hosts").touch()
            hosts.clear()
        elif action == "resume":
            (SUPPORT / "smart-dns-hosts").unlink()
            hosts[:] = original
    dig = lambda *args: [LOCAL]
    change_preferences = lambda action, service: None
    flush_dns = lambda: None
    system_dns_applied = lambda: primary
    CONFIG = SUPPORT / "dns.json"
    CONFIG.write_text(json.dumps(make_config([])))
    install_watch = lambda: None
    check_connection = lambda target: True
    enable_dns([], "USB")
    assert hosts == [], "hosts still shadows the active USB DNS"
    sync_primary_hosts()
    primary = False
    sync_primary_hosts()
    sync_primary_hosts()
    assert actions == ["suspend", "resume"] and hosts == original
`);
});

test("selecting configured Smart DNS also recovers a stopped local Xray", async () => {
  const { bezMacInstallerScript } = await import("../src/macos-installer.js");
  const script = bezMacInstallerScript("https://test.invalid", "test");
  const body = script.slice(script.indexOf("dns_policy_build() {"), script.indexOf("\noff_bez()"));
  const result = spawnSync("bash", ["-c", `
set -eu
BEZ_PYTHON=/usr/bin/python3
APP_DIR=$(mktemp -d); trap 'rm -rf "$APP_DIR"' EXIT
CONFIG_PATH="$APP_DIR/config.json"; echo '{"routing":{"rules":[]}}' > "$CONFIG_PATH"
SOCKS_PORT=28108
state_mode(){ echo smart; }; vpn_native_configured(){ return 1; }; vpn_legacy_loaded(){ return 1; }
restore_proxies(){ :; }
need_macos(){ :; }; installed(){ :; }; loaded(){ return 1; }
smart_dns_configured(){ :; }; launchctl(){ echo 'state = running'; }
read_ports(){ :; }; run_privileged(){ :; }; nc(){ :; }
start_daemon(){ echo started; }; wait_proxy(){ :; }
` + body + "\nsmart_dns_on"], {encoding:"utf8"});
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /started/);
});

test("Google HTTPS failure after activation restores DNS and checks again during use", () => {
  verifyController(`
with tempfile.TemporaryDirectory() as directory:
    SUPPORT = Path(directory)
    SNAPSHOT = SUPPORT / "network.plist"
    PLIST = SUPPORT / "daemon.plist"
    SNAPSHOT.write_bytes(plistlib.dumps({"usb": {}, "wifi": {}}))
    PLIST.touch()
    active = []
    health_settings = lambda: {**HEALTH_DEFAULTS, "mode": "strict", "retryDelay": 0, "grace": 0}
    verify_site_route = lambda: None
    google_online = lambda: False
    primary_service_ids = lambda: {"usb"}
    system_dns_applied = lambda: True
    disable_dns = lambda service=None: active.append(service)
    periodic_health()
    assert active == ["usb"]
    active.clear()
    assert not check_connection("usb")
    assert active == ["usb"]
    assert "Google" in (SUPPORT / "smart-dns-last-error").read_text()
    google_online = lambda: True
    assert check_connection("usb")
    system_dns_applied = lambda: False
    google_online = lambda: False
    assert check_connection("wifi")  # secondary service has no ordinary system traffic
    assert active == ["usb"]
`);
});

test("the tunnel routes only synthetic destinations and accepts only public resolved addresses", () => {
  verifyController(`
config = make_config([["proxy", ["chatgpt.com"], []]], 28108)
tun, = [item for item in config["inbounds"] if item["type"] == "tun"]
assert tun["route_address"] == [SITE_IP + "/32", VIRTUAL_NET]
socks, = [item for item in config["outbounds"] if item["type"] == "socks"]
assert socks["server"] == LOCAL and socks["server_port"] == 28108
rules = config["route"]["rules"]
resolve, = (i for i,r in enumerate(rules) if r.get("action") == "resolve")
deny, = (i for i,r in enumerate(rules) if "127.0.0.0/8" in r.get("ip_cidr", []))
proxy, = (i for i,r in enumerate(rules) if r.get("outbound") == "xray")
assert resolve < deny < proxy
assert rules[-1] == {"inbound": ["sites"], "action": "reject"}
`);
});

test("enabling Smart DNS fails with a restored scoped service when Google never returns 204", () => {
  verifyController(`
with tempfile.TemporaryDirectory() as directory:
    SUPPORT = Path(directory)
    actions = []
    health_settings = lambda: {**HEALTH_DEFAULTS, "mode": "strict", "retryDelay": 0, "grace": 0}
    verify_site_route = lambda: None
    def google_online():
        actions.append("google")
        return False
    apply_dns = lambda policy, service, port: actions.append(("apply", service, port))
    install_watch = lambda: actions.append("watch")
    system_dns_applied = lambda: True
    primary_service_ids = lambda: {"usb"}
    disable_dns = lambda service: actions.append(("restore", service))
    def stop_idle_watch():
        assert "Прежний DNS восстановлен" in (SUPPORT / "smart-dns-last-error").read_text()
        actions.append("stop")
    try:
        enable_dns([], "usb", 28108)
        raise AssertionError("an offline configuration was accepted")
    except RuntimeError as error:
        assert "Smart DNS отключён" in str(error)
    assert actions == [("apply", "usb", 28108), "watch", "google", "google", ("restore", "usb"), "stop"]
    assert "Прежний DNS восстановлен" in (SUPPORT / "smart-dns-last-error").read_text()
`);
});

test("health policy can be disabled or warn without rolling back DNS", () => {
  verifyController(`
with tempfile.TemporaryDirectory() as directory:
    SUPPORT = Path(directory)
    settings = {**HEALTH_DEFAULTS, "mode": "off", "retryDelay": 0}
    health_settings = lambda: settings
    actions = []
    system_dns_applied = lambda: actions.append("system") or True
    verify_site_route = lambda: actions.append("route")
    google_online = lambda: actions.append("google") or False
    disable_dns = lambda service=None: actions.append("rollback")
    assert check_connection()
    assert actions == []
    settings["mode"] = "warn"
    assert check_connection()
    assert actions == ["system", "route", "google"] * settings["attempts"]
    assert "оставлен включённым" in (SUPPORT / "smart-dns-last-error").read_text()
    google_online = lambda: True
    assert check_connection()
    assert not (SUPPORT / "smart-dns-last-error").exists()
`);
});

test("a valid TLS HTTP response including 403 is accepted, while a timeout fails", () => {
  verifyController(`
dig = lambda name, *options: ["192.0.2.123"] if name == "example.com" else [SITE_IP]
https_status = lambda *args: "403"
verify_site_route()
https_status = lambda *args: ""
try:
    verify_site_route()
    raise AssertionError("timeout accepted")
except RuntimeError as error:
    assert "HTTPS" in str(error)
assert validate_health_settings({"mode": "off"})["timeout"] == 12
try:
    validate_health_settings({"attempts": 0})
    raise AssertionError("invalid attempts accepted")
except ValueError:
    pass
`);
});

test("DNS rollback keeps the journal until fresh preferences verify every restored preimage", async () => {
  const { macosSmartDnsPreferences } = await import("../src/macos-smart-dns.js");
  const restore = macosSmartDnsPreferences.slice(macosSmartDnsPreferences.indexOf("SCPreferencesCommitChanges"));
  const reopen = restore.indexOf('SCPreferencesCreate(nil, "Bez Smart DNS rollback readback"');
  const read = restore.indexOf("SCNetworkServiceCopy(readback");
  const check = restore.indexOf("isEqual(to: original)");
  const journal = restore.indexOf("if restore { try writeSnapshot() }");
  assert.ok(reopen >= 0 && reopen < read && read < check && check < journal, restore);
  assert.match(restore, /DNS rollback readback mismatch; saved preferences retained/);
});
