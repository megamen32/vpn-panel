import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { macosBezWebUiPython } from "../src/macos-installer.js";

test("Mac desktop state projects observed status and dispatches only supported contract actions", () => {
  const fixture = String.raw`
import ast, base64, contextlib, copy, hashlib, ipaddress, json, os, re, shlex, sys, tempfile, threading, types
from pathlib import Path
tree = ast.parse(sys.stdin.read())
wanted = {"BEZ_DESKTOP_CONTRACT", "DESKTOP_HOSTS", "DESKTOP_HOST_TARGETS"}
nodes = [node for node in tree.body if
         isinstance(node, ast.FunctionDef) and (node.name == "bez_rust_binary" or node.name.startswith(("desktop_", "bez_desktop_"))) or
         isinstance(node, ast.Assign) and any(isinstance(target, ast.Name) and target.id in wanted for target in node.targets)]
ns = dict(json=json, _bez_contract_base64=base64, re=re, Path=Path, hashlib=hashlib, ipaddress=ipaddress, shlex=shlex)
exec(compile(ast.Module(body=nodes, type_ignores=[]), "<desktop>", "exec"), ns)
legacy = {"running": True, "profile": "all", "connection": "socks", "activeProxy": "socks",
          "proxy": {"http": "127.0.0.1:28109", "socks": "127.0.0.1:28108"},
          "network": {"label": "Wi-Fi"}, "measurements": {"edge-a": {"latencyMs": 12, "speedMbps": 41.25}},
          "endpoint": {"selected": "auto", "strategy": "leastping", "primary": "edge-a", "candidates": ["edge-a"],
                       "routes": [{"tag": "edge-a", "role": "main", "primary": True}]}}
support = {"telemetryEnabled": False, "supportEnabled": False, "consentUntil": None}
calls = []
def run_cli(arguments):
    calls.append(arguments)
    if arguments[0] == "profile": legacy["profile"] = arguments[1]
    if arguments[0] == "connection":
        legacy["connection"] = arguments[1]
        legacy["running"] = arguments[1] != "off"
    return "done"
def site_edit(payload):
    calls.append(["site", payload])
    return {"host": payload["address"], "route": "direct"}
with tempfile.TemporaryDirectory() as directory:
    folder = Path(directory)
    hosts = folder / "hosts"
    hosts.write_text("127.0.0.1 localhost mymac.local\n::1 localhost\n# Some.Host explanatory text\n" + ns["DESKTOP_HOSTS"]["begin"] +
                     "\n# OpenAI/Claude via vpn2 Xray SNI edge\n192.0.2.1 chatgpt.com\n# 192.0.2.2 proton.me\n" +
                     ns["DESKTOP_HOSTS"]["end"] + "\n")
    proxy_state = folder / "proxy-state"
    proxy_state.touch()
    ns.update(APP_DIR=folder, HOSTS_SOURCE_PATH=hosts, PROXY_STATE=proxy_state, CLI_VERSION="1.2.0",
              CSRF_TOKEN="local-csrf", status_payload=lambda: copy.deepcopy(legacy),
              support_settings_payload=lambda: copy.deepcopy(support),
              cli_update_payload=lambda: {"state": "idle", "currentVersion": "1.2.0", "autoUpdateEnabled": True},
              update_payload=lambda: {"state": "idle"}, network_context=lambda: {"label": "fallback"},
              PROFILE_COMMAND_LOCK=threading.Lock(), COMMAND_LOCK=threading.Lock(),
              site_runtime_guard=contextlib.nullcontext, bez_connection_guard=lambda mode: contextlib.nullcontext(), run_cli=run_cli, site_edit=site_edit,
              start_update=lambda: {"state": "running"}, start_diagnostics=lambda: {"running": True},
              apply_hosts=lambda target, confirmation=None: calls.append(["hosts", target]) or "done")
    state = ns["desktop_state_payload"]()
    assert state["schema"] == "bez.desktop.state.v1"
    assert state["support"] == support, "project support state when the legacy status omits it"
    assert state["routing"] == {"mode": "full", "default": "proxy"}
    assert state["connection"] == "global" and state["transport"] == "socks"
    assert state["update"]["current"] == "1.2.0" and state["update"]["automatic"]
    assert state["endpoint"]["active"] == "edge-a" and state["endpoint"]["candidates"][0]["id"] == "edge-a"
    assert state["hosts"]["enabledCount"] == 1 and state["hosts"]["totalCount"] == 2
    assert not ns["desktop_hosts_in_group"](["localhost", "mymac.local"], "all")
    assert not ns["desktop_hosts_in_group"](["alias", "broadcasthost"], "all")
    assert not any(node["id"] == "localhost" for node in state["hosts"]["groups"])
    selected = {row["id"]: row["checked"] for row in state["hosts"]["groups"]}
    assert selected["openai"] and not selected["proton"] and not selected["all"]
    assert next(row for row in state["hosts"]["targets"] if row["id"] == "vpn2")["checked"]
    def menu_rows(nodes):
        for node in nodes:
            yield node
            yield from menu_rows(node.get("children", []))
    rows = list(menu_rows(state["menu"]))
    transport = next(node for node in rows if node["id"] == "connection-transport:socks")
    assert transport["checked"] and transport["payload"] == {"action": "connection", "value": "global", "transport": "socks"}
    group = next(node for node in rows if node["id"] == "hosts-group:proton")
    assert group["payload"] == {"action": "hosts-group", "value": "proton", "enabled": True}
    before = hosts.read_bytes()
    for connection, expected in [("http", "global"), ("local", "local"), ("vpn", "vpn"), ("smart-dns", "smart-dns"), (None, "unknown"), ("off", "off")]:
        legacy["connection"] = connection
        observed = ns["desktop_state_payload"]()
        assert observed["connection"] == expected
        assert observed["transport"] is None or expected == "global"
    assert hosts.read_bytes() == before, "reading state must not rewrite hosts"
    legacy["connection"] = "http"
    for mode, command in [("smart", "smart"), ("full", "all"), ("except-ru", "ru"), ("custom", "custom")]:
        status, result = ns["desktop_action"]({"action": "profile", "value": mode})
        assert status == 200 and calls[-1] == ["profile", command]
        assert result["state"]["routing"]["mode"] == mode
    ns["desktop_action"]({"action": "connection", "value": "global", "transport": "socks"})
    assert calls[-1] == ["connection", "socks"]
    ns["desktop_action"]({"action": "endpoint-auto-speed"})
    assert calls[-1] == ["endpoint", "auto", "maxspeed"]
    ns["desktop_action"]({"action": "endpoint", "value": "edge-a"})
    assert calls[-1] == ["endpoint", "edge-a"]
    ns["desktop_action"]({"action": "auto-update", "value": False})
    assert calls[-1] == ["auto-update", "off"]
    ns["desktop_action"]({"action": "hosts-target", "value": "sync"})
    assert calls[-1] == ["hosts", "sync"]
    status, result = ns["desktop_action"]({"action": "route-check", "value": "mcp.example.com"})
    assert status == 200 and result["result"]["route"] == "direct"
    # The agent owns the existing administrator operation; unselected records,
    # loopback entries and a concurrent edit must stay protected.
    privileged = []
    def admin_command(arguments, **kwargs):
        assert arguments[:2] == ["/usr/bin/osascript", "-e"]
        content = next(folder.glob(".hosts-*")).read_text()
        assert "127.0.0.1\tlocalhost\tmymac.local" in content and "::1\tlocalhost" in content
        assert "# 127.0.0.1" not in content and "# Some.Host explanatory text" in content
        assert "192.0.2.1\tchatgpt.com" in content and "192.0.2.2\tproton.me" in content
        assert "# 192.0.2.2" not in content
        assert hashlib.sha256(before).hexdigest() in arguments[2]
        assert "|| exit 73" in arguments[2] and ".bez-tray.bak" in arguments[2]
        privileged.append(arguments)
        return types.SimpleNamespace(returncode=0, stderr="")
    ns.update(os=os, tempfile=tempfile, subprocess=types.SimpleNamespace(run=admin_command))
    ns["desktop_action"]({"action": "hosts-group", "value": "proton", "enabled": True})
    assert len(privileged) == 1 and hosts.read_bytes() == before
    assert not list(folder.glob(".hosts-*")), "privileged candidate must be removed after dispatch"
    def rejected_admin(*args, **kwargs): return types.SimpleNamespace(returncode=73, stderr="concurrent hosts edit")
    ns["subprocess"] = types.SimpleNamespace(run=rejected_admin)
    try: ns["desktop_action"]({"action": "hosts-group", "value": "proton", "enabled": True})
    except RuntimeError as error: assert "concurrent" in str(error)
    else: raise AssertionError("administrator rejection was hidden")
    assert hosts.read_bytes() == before and not list(folder.glob(".hosts-*"))
    count = len(calls)
    assert ns["desktop_action"]({"action": "check"})[0] == 202 and len(calls) == count
    for bad in [
        {"action": "shell", "value": "id"},
        {"action": "profile", "value": "invalid"},
        {"action": "connection", "value": "global", "transport": "invalid"},
        {"action": "auto-update", "value": "true"},
        {"action": "hosts-group", "value": "all", "enabled": "true"},
        {"action": "endpoint", "value": "not-a-candidate"},
        {"action": "route-check", "value": "mcp.example.com; id"},
    ]:
        try: ns["desktop_action"](bad)
        except ValueError: pass
        else: raise AssertionError("invalid action was accepted")
    assert len(calls) == count
    ns["desktop_action"]({"action": "off"})
    assert calls[-1] == ["connection", "off"]
print("canonical projection and action dispatch passed")
`;
  const generated = macosBezWebUiPython(JSON.stringify("https://vpn.example.com"), JSON.stringify("test-client-token"));
  const result = spawnSync("python3", ["-c", fixture], { input: generated, encoding: "utf8", timeout: 15000 });
  assert.equal(result.status, 0, result.stderr + result.stdout);
});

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

test("Mac active tunnel discovery preserves interface boundaries and protects system tunnel owners", () => {
  const fixture = String.raw`
import ast, re, subprocess, sys, types
from pathlib import Path

tree = ast.parse(sys.stdin.read())
node = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "desktop_active_tunnels")
compiled = compile(ast.Module(body=[node], type_ignores=[]), "<active-tunnels>", "exec")
ifconfig = """utun17: flags=8051<UP> mtu 1500
    inet6 fe80::1%utun17 prefixlen 64
utun18: flags=8051<UP> mtu 1500
    options=6460
en8: flags=8863<UP> mtu 1500
bridge100: flags=8a63<UP> mtu 1500
    inet 192.168.234.1 netmask 0xffffff00
utun19: flags=8051<UP> mtu 16000
    inet6 fd03:74a4:f492::2 prefixlen 64
utun20: flags=8051<UP> mtu 1500
    inet 198.18.0.1 --> 198.18.0.1 netmask 0xffffff00
en0: flags=8863<UP> mtu 1500
    inet 10.77.0.43 netmask 0xffffff00
utun21: flags=8051<UP> mtu 1500
    inet6 fd00::42 prefixlen 64
utun22: flags=8051<UP> mtu 1500
    inet 100.64.0.10 --> 100.64.0.10 netmask 0xffffffff
utun23: flags=8051<UP> mtu 1500
    inet 10.11.12.13 netmask 0xffffff00
utun24: flags=8051<UP> mtu 1500
    inet 10.11.12.14 netmask 0xffffff00
"""
def row(name, pid, unit):
    return f"kctl 0 0 0 0 524288 524288 {name}:{pid} 00182 00000000 0000000000000023 00008000 00000000 1 0 000000 {unit} 5 com.apple.net.utun_control"

class Fake:
    PIPE = subprocess.PIPE
    SubprocessError = subprocess.SubprocessError

    def run(self, args, **kwargs):
        if args[0] == "/sbin/ifconfig":
            output = ifconfig
        elif args[0] == "/usr/sbin/netstat":
            output = "\n".join([row("nehelper", 202, 19), row("remotepairingd", 1233, 20),
                row("sing-box", 1234, 21), row("nehelper", 202, 22), row("tailscaled", 1235, 23),
                row("xray", 1236, 24), row("sing-box", 1234, 25), row("xray", 1236, 25)])
        elif args[0] == "/bin/ps":
            output = "\n".join([
                "1233 /Library/Apple/System/Library/PrivateFrameworks/RemotePairing.framework/remotepairingd",
                f"1234 {Path.home()}/Library/Application Support/BezVPN/bin/sing-box",
                "202 /usr/libexec/nehelper",
                "1235 /Applications/Tailscale.app/Contents/MacOS/Tailscale",
                "1236 /opt/homebrew/bin/xray"])
        else:
            raise AssertionError(args)
        return types.SimpleNamespace(stdout=output, returncode=0)

def observed(runtime):
    ns = dict(re=re, subprocess=runtime, Path=Path)
    exec(compiled, ns)
    return {row["id"]: row for row in ns["desktop_active_tunnels"]({"running": False})}

actual = observed(Fake())
assert set(actual) == {"utun20", "utun21", "utun22", "utun23", "utun24"}, actual
assert "198.18.0.1" in actual["utun20"]["label"] and actual["utun20"]["bezOwned"] and actual["utun20"]["enabled"]
assert "Bez забыл туннель" in actual["utun20"]["label"]
assert actual["utun21"]["owner"] == "nehelper" and not actual["utun21"]["enabled"]
assert actual["utun22"]["owner"] == "tailscaled" and not actual["utun22"]["enabled"]
assert actual["utun23"]["owner"] == "xray" and not actual["utun23"]["bezOwned"]
assert actual["utun24"]["owner"] == "unknown" and not actual["utun24"]["enabled"]

class TimedOut(Fake):
    def run(self, args, **kwargs):
        if args[0] == "/usr/sbin/netstat":
            raise subprocess.TimeoutExpired(args, 3)
        return super().run(args, **kwargs)

assert all(not v["enabled"] and v["owner"] == "unknown" for v in observed(TimedOut()).values())
print("active tunnel discovery regression passed")
`;
  const generated = macosBezWebUiPython(JSON.stringify("https://vpn.example.com"), JSON.stringify("test-client-token"));
  const result = spawnSync("python3", ["-c", fixture], { input: generated, encoding: "utf8", timeout: 15000 });
  assert.equal(result.status, 0, result.stderr + result.stdout);
});
