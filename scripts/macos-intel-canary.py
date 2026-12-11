#!/usr/bin/env python3
"""Native, externally supervised Bez Intel canary. Never renews its own lease."""
import argparse
import contextlib
import copy
import datetime
import fcntl
import hashlib
import http.client
import json
import os
from pathlib import Path
import platform
import plistlib
import pwd
import re
import shlex
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
import uuid

SCHEMA = "bez.intel.canary.v1"
LABELS = ("com.bezrabotnyi.bez", "com.bezrabotnyi.bez-web",
          "com.bezrabotnyi.bez-tray", "com.bezrabotnyi.bez-auto-update")
PHASES = ("install", "http", "profile-smart", "profile-full", "warning-cache",
          "global", "reinstall-global", "local", "reinstall-local",
          "off", "reinstall-off", "rollback", "diagnostics", "loss-ready", "expiry", "finish")
BACKUP_NAMES = ("config.json", "config-base.json", "state", "ports", "proxy-mode",
                "endpoint", "heal-rules.json", "custom-policy.json")
USER_HOME = Path(pwd.getpwuid(os.getuid()).pw_dir)
BASE = USER_HOME / "Library/Application Support/BezCanary"
APP = USER_HOME / "Library/Application Support/BezVPN"
CLI = USER_HOME / ".local/bin/bez"
AGENTS = USER_HOME / "Library/LaunchAgents"


class CanaryError(Exception):
    def __init__(self, code, detail=None):
        self.code, self.detail = code, detail
        super().__init__(code)


def require(condition, code):
    if not condition:
        raise CanaryError(code)


def utc():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def atomic_json(path, value):
    path = Path(path)
    fd, temp = tempfile.mkstemp(prefix=".json-", dir=str(path.parent))
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(value, stream, ensure_ascii=False, sort_keys=True, indent=2)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp, path)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)


def private_file(path, executable=False):
    path = Path(path)
    value = path.lstat()
    require(stat.S_ISREG(value.st_mode) and not path.is_symlink(), "unsafe_file_type")
    require(value.st_uid == os.getuid() and value.st_mode & (0o022 if executable else 0o077) == 0, "unsafe_file_owner_or_mode")
    if executable:
        require(os.access(path, os.X_OK), "executable_required")
    return path


def private_dir(path, create=False):
    path = Path(os.path.abspath(path))
    require(path != BASE and BASE in path.parents, "run_directory_outside_canary_root")
    cursor = BASE
    if not BASE.exists():
        require(create, "canary_root_missing")
        BASE.mkdir(mode=0o700)
    require(not BASE.is_symlink() and BASE.stat().st_uid == os.getuid()
            and BASE.stat().st_mode & 0o077 == 0, "unsafe_canary_root")
    for part in path.relative_to(BASE).parts:
        cursor = cursor / part
        if not cursor.exists():
            require(create, "run_directory_missing")
            cursor.mkdir(mode=0o700)
        value = cursor.lstat()
        require(stat.S_ISDIR(value.st_mode) and not cursor.is_symlink()
                and value.st_uid == os.getuid() and value.st_mode & 0o077 == 0, "unsafe_run_directory")
    return path


def command(argv, timeout=8):
    try:
        result = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired):
        raise CanaryError("read_command_failed", {"command": Path(argv[0]).name, "timeoutSeconds": timeout})
    return result.returncode, result.stdout[:262144].decode("utf-8", "replace"), result.stderr[:4096].decode("utf-8", "replace")


ROOT_PROXY_HELPER = Path("/Library/PrivilegedHelperTools/com.bezrabotnyi.bez")
ROOT_PROXY_CONTROL = Path("/Library/Application Support/BezVPN/bez-network-control")


def require_root_proxy_trust():
    try:
        for path in (Path("/"), Path("/Library"), ROOT_PROXY_HELPER.parent,
                     Path("/Library/Application Support"), ROOT_PROXY_CONTROL.parent):
            info = path.lstat()
            require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and info.st_mode & 0o022 == 0,
                    "root_proxy_component_untrusted")
        for path in (ROOT_PROXY_HELPER, ROOT_PROXY_CONTROL):
            info = path.lstat()
            require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_mode & 0o022 == 0
                    and info.st_nlink == 1 and os.access(path, os.X_OK), "root_proxy_component_untrusted")
    except OSError:
        raise CanaryError("root_proxy_component_untrusted")


def root_proxy_state(expected, mode=None, port=None):
    """Fresh read-only proof from the package's fixed, UID-bound root helper."""
    require_root_proxy_trust()
    try:
        code, output, _ = command(["/usr/bin/sudo", "-k", "-n", str(ROOT_PROXY_HELPER),
                                  "proxy-capabilities"], timeout=12)
    except CanaryError:
        raise CanaryError("root_proxy_capabilities_failed")
    require(code == 0 and len(output.encode("utf-8")) < 16384, "root_proxy_capabilities_failed")
    try:
        value = json.loads(output)
    except ValueError:
        raise CanaryError("root_proxy_capabilities_invalid")
    require(isinstance(value, dict), "root_proxy_capabilities_invalid")
    require(value.get("schema") == "bez.proxy-control.v1" and value.get("action") == "proxy-capabilities"
            and value.get("journalSchema") == "bez.proxy-journal.v1"
            and value.get("ok") is True and value.get("code") == "ok" and value.get("stage") == "complete"
            and isinstance(value.get("requestId"), str)
            and re.fullmatch(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}", value["requestId"]) is not None,
            "root_proxy_capabilities_invalid")
    require(type(value.get("uid")) is int and value["uid"] == os.getuid(), "root_proxy_uid_mismatch")
    require(all(type(value.get(key)) is int and value[key] >= 0
                for key in ("generation", "remainingOwnedGroups", "uncertainGenerations")),
            "root_proxy_capabilities_invalid")
    budget = value.get("workerTimeoutSeconds")
    require(type(budget) in (int, float) and 0 < budget <= 8
            and value.get("state") in ("off", "active", "drift", "pending")
            and (value.get("blocker") is None or isinstance(value["blocker"], str)),
            "root_proxy_capabilities_invalid")
    require(value.get("durableRestore") is True and value.get("verified") is True
            and value.get("writerStopped") is True and value["uncertainGenerations"] == 0,
            "root_proxy_state_unverified")
    require(expected in ("active", "off") and value["state"] == expected, "root_proxy_state_mismatch")
    if expected == "active":
        require(mode in ("http", "socks") and type(port) is int and 1024 <= port <= 65535
                and value["remainingOwnedGroups"] > 0 and value.get("mode") == mode
                and type(value.get("port")) is int and value["port"] == port
                and value.get("blocker") is None, "root_proxy_active_mismatch")
    else:
        require(value["remainingOwnedGroups"] == 0, "root_proxy_owned_groups_remain")
    # Keep public evidence bounded to protocol fields; never return arbitrary helper output.
    keys = ("schema", "action", "requestId", "uid", "generation", "state", "verified",
            "durableRestore", "writerStopped", "remainingOwnedGroups", "uncertainGenerations",
            "workerTimeoutSeconds", "journalSchema")
    proof = {key: value[key] for key in keys}
    if expected == "active":
        proof.update(mode=mode, port=port)
    if value.get("blocker") is not None:
        proof["blocked"] = True
    return {**proof, "source": "fixed-root-helper", "observedAt": utc()}


def public_proof_hash(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def stage_candidate(source, staged, expected_sha256):
    source, staged = private_file(source), Path(staged)
    contents = source.read_bytes()
    require(hashlib.sha256(contents).hexdigest() == expected_sha256, "candidate_hash_mismatch")
    if staged.exists() or staged.is_symlink():
        # A controller may arm this exact path before bootstrapping a Local baseline.
        # Do not truncate or replace an already enrolled identical candidate.
        private_file(staged, executable=True)
        require(digest(staged) == expected_sha256, "candidate_copy_mismatch")
        return
    descriptor = os.open(staged, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o700)
    os.fchmod(descriptor, 0o700)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(contents)
        stream.flush()
        os.fsync(stream.fileno())
    require(digest(staged) == expected_sha256, "candidate_copy_mismatch")


def parse_launchd_disabled(output):
    # Never accept stdout at command()'s 256 KiB truncation boundary.
    require(isinstance(output, str) and len(output.encode("utf-8")) < 262144
            and "\x00" not in output,
            "disabled_agent_inventory_invalid")
    match = re.fullmatch(r"\s*disabled services\s*=\s*\{(.*?)\}\s*", output, re.DOTALL)
    require(match is not None, "disabled_agent_inventory_invalid")
    states = {}
    for line in match.group(1).splitlines():
        if not line.strip():
            continue
        row = re.fullmatch(r'\s*"([^"\r\n]*)"\s*=>\s*(true|false|disabled|enabled)\s*', line)
        require(row is not None, "disabled_agent_inventory_invalid")
        label = row.group(1)
        if label in LABELS:
            require(label not in states, "disabled_agent_inventory_invalid")
            states[label] = row.group(2) in ("true", "disabled")
    # No override in a complete launchd map means enabled, not unknown.
    return {label: states.get(label, False) for label in LABELS}


def launchd_disabled_state():
    code, output, _ = command(["/bin/launchctl", "print-disabled", "gui/{}".format(os.getuid())])
    require(code == 0, "disabled_agent_inventory_failed")
    return parse_launchd_disabled(output)


def assignment(path, name):
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        if line.startswith(name + "="):
            values = shlex.split(line[len(name) + 1:], posix=True)
            require(len(values) == 1, "invalid_candidate_metadata")
            return values[0]
    raise CanaryError("candidate_metadata_missing")


def native_guard(expected_host=None, expected_user=None):
    require(platform.system() == "Darwin" and platform.machine() == "x86_64", "darwin_intel_required")
    code, translated, _ = command(["/usr/sbin/sysctl", "-n", "sysctl.proc_translated"])
    require(code != 0 or translated.strip() != "1", "rosetta_not_supported")
    user = pwd.getpwuid(os.getuid()).pw_name
    require(os.getuid() != 0, "interactive_user_required")
    code, console_user, _ = command(["/usr/bin/stat", "-f", "%Su", "/dev/console"])
    require(code == 0 and console_user.strip() == user, "console_user_required")
    if expected_user:
        require(user == expected_user, "unexpected_user")
    if expected_host:
        require(socket.gethostname().casefold() == expected_host.casefold(), "unexpected_host")
    return {"host": socket.gethostname(), "arch": platform.machine(), "uid": os.getuid(), "user": user}


def launch_state(label, domain=None):
    domain = domain or "gui/{}".format(os.getuid())
    code, text, _ = command(["/bin/launchctl", "print", domain + "/" + label])
    pid = re.search(r"(?m)^\s*pid = (\d+)\s*$", text)
    return {"loaded": code == 0, "running": code == 0 and "state = running" in text,
            "pid": int(pid.group(1)) if pid else None}


def plist_args(label):
    path = AGENTS / (label + ".plist")
    require(path.is_file() and not path.is_symlink(), "owned_plist_missing")
    with path.open("rb") as stream:
        value = plistlib.load(stream)
    require(value.get("Label") == label, "launchd_label_mismatch")
    return value.get("ProgramArguments", [])


def owned_plists():
    xray, web, tray = str(APP / "bin/xray"), str(APP / "web-ui.py"), str(APP / "bez-tray")
    core_args, web_args, tray_args = (plist_args(label) for label in LABELS[:3])
    require((core_args[:1] == [xray] and str(APP / "config.json") in core_args) or
            ("/Library/Application Support/BezVPN/native-xray.py" in core_args
             and xray in core_args and str(APP / "config.json") in core_args), "unowned_core_plist")
    require(web in web_args and "--port" in web_args and "28110" in web_args, "unowned_web_plist")
    require(tray_args[:1] == [tray], "unowned_tray_plist")
    return {label: launch_state(label) for label in LABELS}


def ports():
    result = {}
    for line in (APP / "ports").read_text().splitlines():
        key, _, value = line.partition("=")
        if key in ("socks", "http"):
            require(value.isdecimal() and 1024 < int(value) < 65536, "invalid_proxy_port")
            result[key] = int(value)
    require(set(result) == {"socks", "http"} and result["socks"] != result["http"], "invalid_proxy_ports")
    return result


def selected_proxy_mode():
    path = APP / "proxy-mode"
    if path.exists():
        for line in path.read_text().splitlines():
            if line in ("mode=http", "mode=socks"):
                return line.partition("=")[2]
    return "http"


def listener_pids(port):
    code, text, _ = command(["/usr/sbin/lsof", "-nP", "-a", "-iTCP:{}".format(port), "-sTCP:LISTEN", "-Fp"])
    if code not in (0, 1):
        raise CanaryError("listener_inventory_failed")
    return sorted({int(line[1:]) for line in text.splitlines() if re.fullmatch(r"p\d+", line)})


def verify_proxy_listeners(running):
    found = {}
    for kind, port in ports().items():
        pids = listener_pids(port)
        if not running:
            require(not pids, "proxy_listener_remains")
        else:
            require(bool(pids), "proxy_listener_missing")
            for pid in pids:
                code, owner, _ = command(["/bin/ps", "-p", str(pid), "-o", "uid="])
                require(code == 0 and owner.strip() == str(os.getuid()), "proxy_listener_wrong_user")
                code, files, _ = command(["/usr/sbin/lsof", "-a", "-p", str(pid), "-d", "txt", "-Fn"])
                require(code == 0 and "n" + str(APP / "bin/xray") in files.splitlines(), "proxy_listener_wrong_executable")
        found[kind] = pids
    return found


def network_state():
    code, text, _ = command([str(APP / "network-services"), "list"], timeout=10)
    require(code == 0, "network_inventory_failed")
    rows = json.loads(text)
    require(isinstance(rows, list) and rows, "network_inventory_empty")
    return {row["id"]: {key: row.get(key) for key in ("name", "dns", "dnsPort", "proxies", "vpn", "enabled", "connected")}
            for row in rows}


PROXY_GROUPS = tuple((kind + "Enable", kind + "Proxy", kind + "Port") for kind in ("HTTP", "HTTPS", "SOCKS")) + (
    ("ProxyAutoConfigEnable",), ("ProxyAutoDiscoveryEnable",))


def proxy_preferences():
    with Path("/Library/Preferences/SystemConfiguration/preferences.plist").open("rb") as stream:
        preferences = plistlib.load(stream)
    services = preferences.get("NetworkServices")
    require(isinstance(services, dict), "system_proxy_preferences_unavailable")
    return {key: value.get("Proxies", {}) for key, value in services.items() if isinstance(value, dict)}


def expected_off_proxies(current, saved):
    result = copy.deepcopy(current)
    for service, entry in saved.items():
        require(isinstance(entry, dict) and isinstance(entry.get("original"), dict)
                and isinstance(entry.get("applied"), dict), "invalid_proxy_ownership_snapshot")
        if service not in result:
            continue
        before, original, applied = current[service], entry["original"], entry["applied"]
        for keys in PROXY_GROUPS:
            if {key: before[key] for key in keys if key in before} != {key: applied[key] for key in keys if key in applied}:
                continue
            for key in keys:
                if key in original:
                    result[service][key] = original[key]
                else:
                    result[service].pop(key, None)
    return result


def proxy_hash(value):
    return hashlib.sha256(plistlib.dumps(value, fmt=plistlib.FMT_BINARY, sort_keys=True)).hexdigest()


def foreign_services():
    result = {}
    for path in sorted(Path("/Library/LaunchDaemons").glob("*.plist")):
        if path.is_symlink():
            continue
        try:
            with path.open("rb") as stream:
                label = plistlib.load(stream).get("Label")
        except (OSError, ValueError, plistlib.InvalidFileException):
            continue
        if not isinstance(label, str) or label in LABELS or label == "com.bezrabotnyi.bez-vpn" or label.startswith("com.bezrabotnyi.bez-smart-dns"):
            continue
        loaded = launch_state(label, "system")["loaded"]
        if loaded:
            result[label] = {"path": str(path), "sha256": digest(path)}
    return result


def http_request(path, method="GET", payload=None, token=None, host=None, origin=None, timeout=25):
    headers = {"Host": host or "127.0.0.1:28110"}
    if origin is not None:
        headers["Origin"] = origin
    if token is not None:
        headers["X-Bez-CSRF"] = token
    body = None if payload is None else json.dumps(payload).encode()
    if body is not None:
        headers["Content-Type"] = "application/json"
    connection = http.client.HTTPConnection("127.0.0.1", 28110, timeout=timeout)
    try:
        connection.request(method, path, body, headers)
        response = connection.getresponse()
        raw = response.read(1048577)
        require(len(raw) <= 1048576, "http_response_too_large")
        try:
            data = json.loads(raw)
        except ValueError:
            data = {}
        return response.status, data
    finally:
        connection.close()


def current_state(legacy=False):
    status, data = http_request("/api/v1/state", timeout=15)
    if status == 404 and legacy:
        status, data = http_request("/api/status", timeout=15)
        if status == 200:
            connection = data.get("connection")
            return {"profile": {"all": "full", "ru": "except-ru"}.get(data.get("profile"), data.get("profile")),
                    "connection": "global" if connection in ("http", "socks") else connection,
                    "running": bool(data.get("running")), "transport": connection if connection in ("http", "socks") else None}
    require(status == 200 and isinstance(data, dict), "desktop_state_unavailable")
    return {"profile": data.get("routing", {}).get("mode"), "connection": data.get("connection"),
            "running": bool(data.get("running")), "transport": data.get("transport"), "version": data.get("clientVersion")}


def matching_state(actual, expected):
    return all(actual.get(key) == expected.get(key) for key in ("profile", "connection", "running", "transport"))


def files_state():
    return {name: digest(APP / name) if (APP / name).is_file() else None for name in BACKUP_NAMES}


PUBLIC_PROBE_SCHEMA = "bez.intel.canary.probes.v1"


def public_probe_targets(panel_url):
    from urllib.parse import urlsplit
    parsed = urlsplit(panel_url)
    require(parsed.scheme == "https" and parsed.hostname and not parsed.username and not parsed.password
            and not parsed.query and not parsed.fragment, "invalid_public_panel_origin")
    return (
        {"target": "panel", "url": panel_url.rstrip("/") + "/", "expectedStatus": 200, "required": True},
        {"target": "chatgpt-robots", "url": "https://chatgpt.com/robots.txt", "expectedStatus": 200, "required": True},
        {"target": "openai-models-unauthenticated", "url": "https://api.openai.com/v1/models", "expectedStatus": 401, "required": True},
        {"target": "google-connectivity", "url": "https://www.gstatic.com/generate_204", "expectedStatus": 204, "required": False},
    )


def public_https_probes(http_port, panel_url, runner=command):
    observations = []
    for target in public_probe_targets(panel_url):
        code, stdout, _ = runner(["/usr/bin/curl", "-q", "--silent", "--show-error",
            "--location", "--max-redirs", "3", "--noproxy", "",
            "--proxy", "http://127.0.0.1:{}".format(http_port), "--connect-timeout", "5", "--max-time", "12",
            "--output", "/dev/null", "--write-out", "%{http_code}", target["url"]], timeout=15)
        text = stdout.strip()
        http_code = int(text) if re.fullmatch(r"\d{3}", text) else 0
        transport = code == 0 and 100 <= http_code <= 599
        expected = transport and http_code == target["expectedStatus"]
        semantic = ("expected-unauthenticated" if expected and http_code == 401 else "expected"
                    if expected else "transport-error" if not transport else "unexpected-http-status")
        observations.append({"target": target["target"], "required": target["required"],
                             "curlExit": code, "httpCode": http_code, "expectedStatus": target["expectedStatus"],
                             "transportPassed": transport, "expectedStatusPassed": expected, "classification": semantic})
    return {"schema": PUBLIC_PROBE_SCHEMA, "measuredAt": utc(), "ownedHttpPort": http_port,
            "results": observations, "requiredPassed": all(row["expectedStatusPassed"] for row in observations if row["required"])}


def functional_continuity(before, after):
    required_ids = ("panel", "chatgpt-robots", "openai-models-unauthenticated")
    if not isinstance(before, dict) or before.get("schema") != PUBLIC_PROBE_SCHEMA:
        return {"state": "incomplete", "reason": "owned_proxy_baseline_unavailable", "after": after}
    old = {row["target"]: row for row in before.get("results", [])}
    new = {row["target"]: row for row in after.get("results", [])}
    if any(key not in old or key not in new for key in required_ids):
        return {"state": "incomplete", "reason": "required_probe_missing", "before": before, "after": after}
    regressions = []
    failures = []
    for key in required_ids:
        previous, current = old[key], new[key]
        if previous.get("transportPassed") and not current.get("transportPassed"):
            regressions.append({"target": key, "kind": "transport"})
        elif previous.get("expectedStatusPassed") and not current.get("expectedStatusPassed"):
            regressions.append({"target": key, "kind": "required-http-status"})
        if not current.get("transportPassed") or not current.get("expectedStatusPassed"):
            failures.append(key)
    return {"state": "passed" if not failures else "failed", "regressions": regressions,
            "requiredFailures": failures, "before": before, "after": after,
            "scope": "public-https-through-owned-proxy-without-account-authentication"}


def standalone_probe(expected_host, expected_user):
    host = native_guard(expected_host, expected_user)
    verify_proxy_listeners(True)
    result = public_https_probes(ports()["http"], assignment(CLI, "BASE_URL"))
    result.update(host=host, cliVersion=assignment(CLI, "CLI_VERSION"),
                  cliSha256=digest(CLI), configSha256=digest(APP / "config.json"), proxyOwnershipVerified=True)
    return result


def redact(text, secrets):
    for secret in secrets:
        if secret:
            text = text.replace(secret, "[redacted]")
    text = re.sub(r"(?i)(authorization:\s*bearer\s+)\S+", r"\1[redacted]", text)
    text = re.sub(r"(https?://)[^/@\s]+:[^/@\s]+@", r"\1[redacted]@", text)
    text = re.sub(r"\b[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}\b", "[uuid]", text)
    return text[-32768:]


class Run:
    def __init__(self, directory):
        self.directory = private_dir(directory)
        self.meta = json.loads(private_file(self.directory / "run.json").read_text())
        require(self.meta.get("schema") == SCHEMA, "unknown_canary_schema")
        native_guard(self.meta["host"]["host"], self.meta["host"]["user"])
        require(self.meta["host"]["uid"] == os.getuid(), "unexpected_uid")
        self.report = json.loads(private_file(self.directory / "report.json").read_text())
        self.logs = []
        self.phase = None
        self.secrets = [assignment(self.meta["candidate"], "CONFIG_TOKEN")]
        if CLI.exists():
            self.secrets.append(assignment(CLI, "CONFIG_TOKEN"))

    def save(self):
        gates = self.report.get("gates", {})
        steps = self.report.get("steps", [])
        self.report["candidatePassed"] = (
            self.report.get("status") == "complete_safe_off" and
            self.report.get("completed") == list(PHASES) and
            [row.get("phase") for row in steps] == list(PHASES) and
            all(row.get("status") == "passed" for row in steps) and
            gates.get("safety", {}).get("state") == "passed" and
            gates.get("functionalContinuity", {}).get("state") == "passed")
        atomic_json(self.directory / "run.json", self.meta)
        atomic_json(self.directory / "report.json", self.report)

    def watchdog(self, operation="status"):
        path = private_file(self.meta["watchdog"], executable=True)
        require(digest(path) == self.meta["watchdogSha256"], "watchdog_changed")
        args = [str(path), operation, "--dir", self.meta["watchdogDir"]]
        if operation == "expire":
            key = private_file(Path(self.meta["watchdogDir"]) / "lease.key")
            args.extend(["--token-file", str(key)])
        code, text, _ = command(args, timeout=4)
        require(code == 0, "watchdog_command_failed")
        value = json.loads(text)
        require(value.get("schema") == "bez.canary.watchdog.v1", "watchdog_schema_mismatch")
        return value

    def guard(self, minimum=15):
        value = self.watchdog()
        require(value.get("phase") == "armed" and value.get("watchdogAlive") is True
                and value.get("manualStop") is False
                and isinstance(value.get("remainingSeconds"), (int, float))
                and value["remainingSeconds"] >= minimum, "watchdog_lease_unavailable")
        if self.meta.get("leaseId") is None:
            require(self.phase == "install" and isinstance(value.get("leaseId"), str), "lease_not_pinned")
            self.meta["leaseId"] = value["leaseId"]
            self.save()
        require(value.get("leaseId") == self.meta["leaseId"], "watchdog_lease_changed")
        require(digest(self.meta["candidate"]) == self.meta["candidateSha256"], "candidate_changed")
        if "install" in self.report.get("completed", []):
            require(digest(CLI) == self.meta["candidateSha256"], "installed_cli_changed")
        return value

    def execute(self, args, timeout=60, env=None):
        self.guard()
        started = time.monotonic()
        with tempfile.TemporaryFile(dir=str(self.directory)) as stdout, tempfile.TemporaryFile(dir=str(self.directory)) as stderr:
            process = subprocess.Popen(args, stdout=stdout, stderr=stderr, env=env, start_new_session=True)
            try:
                while process.poll() is None:
                    require(time.monotonic() - started < timeout, "phase_command_timeout")
                    self.guard()
                    time.sleep(0.5)
            except BaseException:
                with contextlib.suppress(ProcessLookupError):
                    os.killpg(process.pid, signal.SIGTERM)
                try:
                    process.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    with contextlib.suppress(ProcessLookupError):
                        os.killpg(process.pid, signal.SIGKILL)
                    process.wait(timeout=3)
                raise
            stdout.seek(0)
            stderr.seek(0)
            out = stdout.read(65536).decode("utf-8", "replace")
            err = stderr.read(65536).decode("utf-8", "replace")
        log_name = "{}-{:02d}.log".format(self.phase, len(self.logs))
        log = self.directory / log_name
        log.write_text(redact(out + "\n" + err, self.secrets), encoding="utf-8")
        log.chmod(0o600)
        self.logs.append({"artifact": log_name, "exitCode": process.returncode,
                          "durationSeconds": round(time.monotonic() - started, 2)})
        return process.returncode, out, err

    def check_preserved(self):
        require(digest("/etc/hosts") == self.meta["hostsSha256"], "manual_hosts_changed")
        network = network_state()
        for service, before in self.meta["network"].items():
            require(service in network and all(network[service].get(key) == before.get(key) for key in ("dns", "dnsPort")), "dns_configuration_changed")
        for label, before in self.meta["foreign"].items():
            require(digest(before["path"]) == before["sha256"] and launch_state(label, "system")["loaded"], "foreign_gateway_changed")

    def verify_proxy_restored(self):
        current = proxy_preferences()
        for service, expected in self.meta["expectedOffProxyHashes"].items():
            require(service in current and proxy_hash(current[service]) == expected, "foreign_proxy_configuration_changed")

    def assert_state(self, expected=None):
        self.guard()
        state = current_state()
        require(state["version"] == self.meta["version"], "desktop_version_mismatch")
        self.report["actualUiVersion"] = state["version"]
        owned = owned_plists()
        require(owned[LABELS[1]]["running"] and owned[LABELS[2]]["running"], "desktop_agent_not_running")
        require(owned[LABELS[0]]["loaded"] == state["running"], "core_state_mismatch")
        listeners = verify_proxy_listeners(state["running"])
        require(listener_pids(28110) == [owned[LABELS[1]]["pid"]], "web_listener_wrong_owner")
        proxy_ports = ports()
        if state["connection"] == "global":
            mode = state["transport"]
            require(mode in ("http", "socks"), "unsupported_global_transport")
            proof = root_proxy_state("active", mode, proxy_ports[mode])
            try:
                marker = private_file(APP / "proxy-state").read_bytes()
                backend = private_file(APP / "proxy-backend").read_bytes()
            except (OSError, CanaryError):
                raise CanaryError("global_proxy_not_owned")
            require(marker == b"# bez-proxy-managed-v3\n" and backend == b"root\n", "global_proxy_not_owned")
        else:
            proof = root_proxy_state("off")
            self.verify_proxy_restored()
            require(not any(path.exists() or path.is_symlink() for path in
                            (APP / "proxy-state", APP / "service-proxies.plist", APP / "proxy-backend")),
                    "proxy_snapshot_remains")
            for service, row in network_state().items():
                for value in row.get("proxies") or []:
                    require(not any("127.0.0.1:" + str(port) in value for port in proxy_ports.values()), "owned_system_proxy_remains")
        if expected is not None:
            require(matching_state(state, expected), "connection_or_profile_changed")
        self.check_preserved()
        return {"state": state, "proxyControl": proof, "listeners": {key: len(value) for key, value in listeners.items()},
                "ownedLabels": [label for label, value in owned.items() if value["loaded"]],
                "preserved": {"manualHosts": True, "configuredDns": True, "foreignGateways": True,
                              "foreignProxyRestored": state["connection"] != "global"}}

    def action(self, payload, expected):
        self.guard(30)
        code, session = http_request("/api/v1/session")
        token = session.get("csrfToken") if isinstance(session, dict) else None
        require(code == 200 and isinstance(token, str) and bool(token), "csrf_session_unavailable")
        code, response = http_request("/api/v1/actions", "POST", payload, token=token,
                                      origin="http://127.0.0.1:28110", timeout=45)
        require(code == 200 and response.get("ok", True) is not False, "desktop_action_failed")
        return self.assert_state(expected)

    def setup(self, env=None, should_fail=False):
        before = current_state(legacy=True)
        before_files = files_state()
        before_cli = digest(CLI)
        environment = os.environ.copy()
        if env:
            environment.update(env)
        environment.update(BEZ_SETUP_STAGED_CLI=self.meta["candidate"], BEZ_EXPECTED_VERSION=self.meta["version"])
        code, _, _ = self.execute(["/bin/bash", self.meta["candidate"], "setup"], timeout=180, env=environment)
        require((code != 0) if should_fail else (code == 0), "setup_result_unexpected")
        if should_fail:
            require(files_state() == before_files and digest(CLI) == before_cli, "setup_rollback_bytes_mismatch")
        else:
            require(digest(CLI) == self.meta["candidateSha256"], "installed_cli_hash_mismatch")
            code, version, _ = command([str(CLI), "version"])
            require(code == 0 and version.strip() == self.meta["version"], "installed_cli_version_mismatch")
            self.report["actualCliVersion"] = version.strip()
        return self.assert_state(before)

    def shim(self, kind, code=7):
        directory = self.directory / ("fault-" + kind)
        directory.mkdir(mode=0o700, exist_ok=True)
        if kind == "curl":
            target = assignment(self.meta["candidate"], "BASE_URL").rstrip("/") + "/api/user/client-xray-config?mode="
            source = "#!/bin/bash\nfor arg in \"$@\"; do\n  case \"$arg\" in " + shlex.quote(target) + "*) exit " + str(code) + ";; esac\ndone\nexec /usr/bin/curl \"$@\"\n"
            path = directory / "curl"
        else:
            marker = directory / "used"
            if marker.exists():
                marker.unlink()
            path = directory / "launchctl"
            source = ("#!/bin/bash\nif [[ \"$#\" == 3 && \"$1\" == bootstrap && \"$2\" == " +
                      shlex.quote("gui/{}".format(os.getuid())) + " && \"$3\" == " +
                      shlex.quote(str(AGENTS / (LABELS[1] + ".plist"))) +
                      " && ! -e " + shlex.quote(str(marker)) + " ]]; then\n  (umask 077; : > " +
                      shlex.quote(str(marker)) + ")\n  exit 70\nfi\nexec /bin/launchctl \"$@\"\n")
        path.write_text(source, encoding="utf-8")
        path.chmod(0o700)
        return {"PATH": str(directory) + ":" + os.environ.get("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")}

    def observe_expiry(self, wait=135):
        # Read-only loss-of-contact proof. Reserve one bounded status call so
        # the total observation stays within the requested deadline.
        deadline = time.monotonic() + max(0, wait - 4)
        while True:
            value = self.watchdog()
            require(value.get("leaseId") == self.meta["leaseId"], "watchdog_lease_changed")
            receipt = value.get("receipt") or {}
            if value.get("phase") == "expired" and value.get("safeOff") is True:
                require(receipt.get("safeOff") is True and receipt.get("errors") == []
                        and receipt.get("remainingOwnedProcesses") == []
                        and receipt.get("remainingOwnedListeners") == [], "watchdog_cleanup_incomplete")
                self.verify_safe_off()
                return {"phase": value["phase"], "safeOff": True, "receipt": receipt,
                        "independentlyVerified": {"launchdOff": True, "listenersOff": True, "autostartOff": True,
                                                  "manualHosts": True, "foreignProxy": True, "configuredDns": True, "foreignGateways": True}}
            require(value.get("phase") in ("armed", "expired"), "watchdog_unexpected_phase_during_expiry")
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise CanaryError("watchdog_expiry_timeout")
            time.sleep(min(20, remaining))

    def verify_safe_off(self):
        for label in LABELS:
            require(not launch_state(label)["loaded"], "owned_launchd_job_remains")
        verify_proxy_listeners(False)
        require(not listener_pids(28110), "web_listener_remains")
        disabled = launchd_disabled_state()
        for label in LABELS:
            require(disabled[label] or not (AGENTS / (label + ".plist")).exists(), "owned_autostart_remains")
        self.check_preserved()
        self.verify_proxy_restored()

    def finish(self):
        value = self.watchdog()
        require(value.get("phase") == "expired" and value.get("safeOff") is True, "safe_off_required")
        self.verify_safe_off()
        require(files_state() == self.meta.get("lastFiles"), "files_changed_after_last_verified_phase")
        for name, saved in self.meta["backup"].items():
            path = APP / name
            if saved is None:
                if path.exists():
                    path.unlink()
            else:
                source = private_file(self.directory / "backup" / name)
                require(digest(source) == saved, "baseline_backup_changed")
                fd, staged = tempfile.mkstemp(prefix=".canary-restore-", dir=str(APP))
                try:
                    os.fchmod(fd, 0o600)
                    with os.fdopen(fd, "wb") as stream:
                        stream.write(source.read_bytes())
                        stream.flush()
                        os.fsync(stream.fileno())
                    os.replace(staged, path)
                finally:
                    if os.path.exists(staged):
                        os.unlink(staged)
        self.verify_safe_off()
        require(files_state() == self.meta["backup"], "baseline_restore_mismatch")
        return {"baselineFilesRestored": True, "connection": "off", "autostart": "disabled"}

    def phase_work(self, phase):
        if phase == "install":
            self.guard(45)
            require(digest(CLI) == self.meta["baselineCliSha256"] and files_state() == self.meta["backup"], "baseline_changed_before_install")
            # Freeze only this product's automatic installer; the watchdog also disables it on expiry.
            code, _, _ = self.execute([str(CLI), "auto-update", "off"], timeout=15)
            require(code == 0, "auto_update_freeze_failed")
            return self.setup()
        if phase == "http":
            before, before_files = current_state(), files_state()
            code, session = http_request("/api/v1/session")
            token = session.get("csrfToken")
            require(code == 200 and isinstance(token, str), "csrf_session_unavailable")
            checks = []
            for label, kwargs in (("host", {"host": "evil.invalid", "token": token}),
                                  ("origin", {"origin": "https://evil.invalid", "token": token}),
                                  ("csrf", {"origin": "http://127.0.0.1:28110", "token": "invalid"})):
                status, _ = http_request("/api/v1/actions", "POST", {"action": "off"}, **kwargs)
                require(status == 403, "http_security_guard_failed")
                checks.append({"case": label, "status": status})
            require(files_state() == before_files and matching_state(current_state(), before), "rejected_http_request_mutated_state")
            self.assert_state(before)
            return {"guards": checks}
        if phase in ("profile-smart", "profile-full"):
            before = current_state()
            before["profile"] = phase.removeprefix("profile-")
            return self.action({"action": "profile", "value": before["profile"]}, before)
        if phase == "warning-cache":
            before = current_state()
            snapshot = files_state()
            environment = os.environ.copy()
            environment.update(self.shim("curl"))
            code, _, err = self.execute([str(CLI), "profile", "smart"], env=environment)
            require(code == 75 and "BEZ_CONFIRM_PROFILE_CACHE:" in err, "cached_profile_warning_missing")
            require(files_state() == snapshot and matching_state(current_state(), before), "warning_mutated_state")
            code, _, _ = self.execute([str(CLI), "profile", "smart", "--use-cached"], env=environment)
            require(code == 0, "confirmed_cached_profile_failed")
            before["profile"] = "smart"
            self.assert_state(before)
            environment.update(self.shim("curl", 60))
            snapshot = files_state()
            code, _, err = self.execute([str(CLI), "profile", "all", "--use-cached"], env=environment)
            require(code != 0 and "BEZ_CONFIRM_PROFILE_CACHE:" not in err and files_state() == snapshot, "tls_error_was_confirmable")
            return {"warningExit": 75, "confirmedCache": True, "tlsErrorRejected": True, **self.assert_state(before)}
        if phase in ("global", "local", "off"):
            before = current_state()
            before.update(connection=phase, running=phase != "off",
                          transport=selected_proxy_mode() if phase == "global" else None)
            return self.action({"action": "connection", "value": phase}, before)
        if phase.startswith("reinstall-"):
            expected = phase.removeprefix("reinstall-")
            require(current_state()["connection"] == expected, "reinstall_scope_mismatch")
            return self.setup()
        if phase == "rollback":
            require(current_state()["connection"] == "off", "rollback_probe_requires_off")
            result = self.setup(env=self.shim("launchctl"), should_fail=True)
            require((self.directory / "fault-launchctl/used").is_file(), "rollback_fault_not_reached")
            return {"injected": "one_owned_web_bootstrap_failure", **result}
        if phase == "diagnostics":
            before = current_state()
            before.update(connection="local", running=True, transport=None)
            self.action({"action": "connection", "value": "local"}, before)
            status, diagnostics = http_request("/api/diagnostics", timeout=15)
            require(status == 200 and isinstance(diagnostics, dict), "diagnostics_unavailable")
            after = public_https_probes(ports()["http"], assignment(self.meta["candidate"], "BASE_URL"), runner=self.execute)
            gate = functional_continuity(self.meta.get("functionalBaseline"), after)
            self.report["gates"]["functionalContinuity"] = gate
            require(gate["state"] == "passed", "functional_continuity_failed")
            return {"diagnosticsReadable": True, "publicHttps": after, **self.assert_state(before)}
        if phase == "loss-ready":
            before = current_state()
            before.update(connection="global", running=True, transport=selected_proxy_mode())
            verified = self.action({"action": "connection", "value": "global"}, before)
            proof = verified["proxyControl"]
            self.meta["lossReady"] = {"connection": "global", "proxyOwned": True, "observedAt": utc(),
                                      "proxyBackend": "root", "proxyControl": proof,
                                      "proxyProofSha256": public_proof_hash(proof)}
            return {"lossReady": self.meta["lossReady"], **verified}
        if phase == "expiry":
            observed = self.observe_expiry()
            natural = observed["receipt"].get("forced") is False
            loss_ready = ("loss-ready" in self.report["completed"] and
                          self.meta.get("lossReady", {}).get("connection") == "global" and
                          self.meta.get("lossReady", {}).get("proxyOwned") is True)
            self.report["gates"]["safety"] = {"state": "passed" if natural and loss_ready else "failed",
                "safeOff": True, "naturalHeartbeatExpiry": natural, "globalBeforeLoss": loss_ready, "evidence": observed}
            self.report["emergencySafeOff"] = True
            require(natural, "forced_expiry_is_not_loss_of_contact_proof")
            require(loss_ready, "global_proxy_loss_proof_missing")
            return observed
        if phase == "finish":
            return self.finish()
        raise CanaryError("unknown_phase")

    def step(self, phase):
        require(phase in PHASES, "unknown_phase")
        completed = self.report["completed"]
        if phase not in ("expiry", "finish"):
            require(self.report["status"] != "failed" and "expiry" not in completed and phase == PHASES[len(completed)], "phase_order_violation")
        if phase == "finish":
            require("expiry" in completed or self.report.get("emergencySafeOff") is True, "expiry_required")
        require(phase not in completed, "phase_already_completed")
        self.phase = phase
        started = time.monotonic()
        entry = {"phase": phase, "startedAt": utc()}
        try:
            if phase not in ("expiry", "finish"):
                self.guard(30 if phase != "install" else 45)
            result = self.phase_work(phase)
            entry.update(status="passed", result=result)
            if phase != "expiry":
                self.meta["lastFiles"] = files_state()
            completed.append(phase)
            self.report["status"] = "complete_safe_off" if phase == "finish" and completed == list(PHASES) else (
                "incomplete_safe_off" if phase == "finish" else "failed" if any(row.get("status") == "failed" for row in self.report["steps"]) else "running")
            if phase == "expiry":
                self.report["safetyPending"] = False
        except Exception as error:
            entry.update(status="failed", error=error.code if isinstance(error, CanaryError) else type(error).__name__)
            self.report["status"] = "failed"
            self.report["safetyPending"] = self.report.get("gates", {}).get("safety", {}).get("safeOff") is not True
            if self.report["safetyPending"]:
                self.report["gates"]["safety"] = {"state": "pending-expiry", "safeOff": False}
            # Return the failure immediately so the external operator stops
            # renewing the lease. Expiry is observed in a separate read-only phase.
            raise
        finally:
            entry.update(durationSeconds=round(time.monotonic() - started, 2), commands=self.logs)
            self.report["steps"].append(entry)
            self.save()


def prepare(args):
    host = native_guard(args.expected_host, args.expected_user)
    require(re.fullmatch(r"[a-f0-9]{64}", args.candidate_sha256) is not None, "invalid_candidate_hash")
    require(re.fullmatch(r"[a-f0-9]{40}", args.source_commit) is not None, "invalid_source_commit")
    candidate = private_file(args.candidate)
    watchdog = private_file(args.watchdog, executable=True)
    require(digest(candidate) == args.candidate_sha256, "candidate_hash_mismatch")
    require(assignment(candidate, "CLI_VERSION") == args.expected_version, "candidate_version_mismatch")
    require("setup_bez()" in candidate.read_text(encoding="utf-8"), "packaged_setup_required")
    require(command(["/bin/bash", "-n", str(candidate)])[0] == 0, "invalid_candidate_syntax")
    require(CLI.is_file() and (APP / "config.json").is_file() and not (APP / "bundle-offline").exists(), "online_existing_install_required")
    code, version, _ = command([str(CLI), "version"])
    require(code == 0 and version.strip() == args.expected_installed_version, "installed_version_mismatch")
    baseline_cli_hash = digest(CLI)
    require(assignment(CLI, "CLI_VERSION") == args.expected_installed_version, "installed_version_mismatch")
    for key in ("BASE_URL", "CONFIG_TOKEN"):
        require(assignment(candidate, key) == assignment(CLI, key), "candidate_account_identity_mismatch")
    baseline = current_state(legacy=True)
    baseline["version"] = version.strip()
    require(baseline["profile"] in ("smart", "full") and baseline["connection"] in ("local", "global", "off"), "baseline_outside_canary_scope")
    owned_plists()
    baseline_disabled = launchd_disabled_state()
    verify_proxy_listeners(baseline["running"])
    # Active system DNS/TUN belongs to a different enrollment, even if the UI misreports it.
    for label in ("com.bezrabotnyi.bez-smart-dns", "com.bezrabotnyi.bez-smart-dns.health", "com.bezrabotnyi.bez-vpn"):
        require(not launch_state(label, "system")["loaded"], "active_system_network_component_outside_scope")
    system_support = Path("/Library/Application Support/BezVPN")
    stale_dns = ("smart-dns-network.plist", "smart-dns-hosts", "smart-dns-global",
                 "smart-dns-health-start", "smart-dns.json")
    require(not any((system_support / name).exists() or (system_support / name).is_symlink() for name in stale_dns),
            "smart_dns_snapshot_outside_canary_scope")
    root_agents = Path("/Library/LaunchDaemons")
    require(not list(root_agents.glob("com.bezrabotnyi.bez-smart-dns*.plist"))
            and not (root_agents / "com.bezrabotnyi.bez-vpn.plist").exists(),
            "system_network_autostart_outside_canary_scope")
    network = network_state()
    require(all(not row.get("vpn") or not row.get("connected") for row in network.values()), "active_foreign_vpn_requires_review")
    proxies = proxy_preferences()
    saved_path = APP / "service-proxies.plist"
    saved = {}
    if saved_path.exists():
        with saved_path.open("rb") as stream:
            saved = plistlib.load(stream)
        require(isinstance(saved, dict), "invalid_proxy_ownership_snapshot")
    require(baseline["connection"] != "global" or bool(saved), "global_proxy_snapshot_required")
    expected_proxies = expected_off_proxies(proxies, saved)
    expected_proxy_hashes = {service: proxy_hash(expected_proxies[service]) for service in network if service in expected_proxies}
    require(len(expected_proxy_hashes) == len(network), "proxy_preferences_service_mismatch")
    functional_baseline = standalone_probe(args.expected_host, args.expected_user) if baseline["running"] else None
    root = private_dir(args.run_dir, create=True)
    require(not (root / "run.json").exists(), "run_already_exists")
    backup = root / "backup"
    backup.mkdir(mode=0o700)
    captured = {}
    for name in BACKUP_NAMES:
        source = APP / name
        require(not source.is_symlink(), "baseline_symlink_rejected")
        captured[name] = digest(source) if source.exists() else None
        if source.exists():
            require(not source.is_symlink(), "baseline_symlink_rejected")
            shutil.copyfile(source, backup / name)
            (backup / name).chmod(0o600)
            require(digest(backup / name) == captured[name] and digest(source) == captured[name], "baseline_changed_during_backup")
    shutil.copyfile(CLI, backup / "bez")
    (backup / "bez").chmod(0o600)
    require(digest(backup / "bez") == baseline_cli_hash and digest(CLI) == baseline_cli_hash
            and files_state() == captured, "baseline_changed_during_backup")
    staged = root / "candidate-bez"
    stage_candidate(candidate, staged, args.candidate_sha256)
    # The lease directory is created by arm, not by the native worker.
    lease = Path(os.path.abspath(args.watchdog_dir))
    require(lease != BASE and BASE in lease.parents, "watchdog_directory_outside_canary_root")
    meta = {"schema": SCHEMA, "runId": uuid.uuid4().hex, "host": host, "version": args.expected_version, "sourceCommit": args.source_commit,
            "baselineCliSha256": baseline_cli_hash,
            "candidate": str(staged), "candidateSha256": args.candidate_sha256,
            "watchdog": str(watchdog), "watchdogSha256": digest(watchdog), "watchdogDir": str(lease),
            "leaseId": None, "hostsSha256": digest("/etc/hosts"), "baseline": baseline, "baselineDisabled": baseline_disabled,
            "network": network, "foreign": foreign_services(), "backup": captured, "lastFiles": captured, "expectedOffProxyHashes": expected_proxy_hashes, "functionalBaseline": functional_baseline}
    report = {"schema": SCHEMA, "runId": meta["runId"], "createdAt": utc(), "host": host,
              "candidate": {"sha256": args.candidate_sha256, "version": args.expected_version, "sourceCommit": args.source_commit},
              "baseline": baseline, "hostsSha256": meta["hostsSha256"], "status": "prepared_read_only",
              "completed": [], "steps": [], "phaseOrder": list(PHASES), "candidatePassed": False,
              "gates": {"safety": {"state": "not-run", "safeOff": False},
                        "functionalContinuity": {"state": "not-run", "before": functional_baseline}}}
    atomic_json(root / "run.json", meta)
    atomic_json(root / "report.json", report)
    return {"ok": True, "status": "prepared_read_only", "runDir": str(root),
            "armArguments": [str(watchdog), "arm", "--dir", str(lease), "--ttl", "90", "--max-seconds", "900",
                             "--candidate", str(staged)],
            "phaseOrder": list(PHASES)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    setup = subparsers.add_parser("prepare")
    for name in ("run-dir", "candidate", "candidate-sha256", "source-commit", "expected-version", "expected-installed-version",
                 "expected-host", "expected-user", "watchdog", "watchdog-dir"):
        setup.add_argument("--" + name, required=True)
    probe = subparsers.add_parser("probe")
    probe.add_argument("--expected-host", required=True)
    probe.add_argument("--expected-user", required=True)
    step = subparsers.add_parser("step")
    step.add_argument("--run-dir", required=True)
    step.add_argument("--phase", required=True, choices=PHASES)
    report = subparsers.add_parser("report")
    report.add_argument("--run-dir", required=True)
    args = parser.parse_args()
    try:
        if args.command == "prepare":
            result = prepare(args)
        elif args.command == "probe":
            result = standalone_probe(args.expected_host, args.expected_user)
        elif args.command == "report":
            result = json.loads(private_file(private_dir(args.run_dir) / "report.json").read_text())
        else:
            root = private_dir(args.run_dir)
            with (root / "worker.lock").open("a+") as lock:
                os.chmod(root / "worker.lock", 0o600)
                fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                run = Run(root)
                run.step(args.phase)
                result = {"ok": True, "phase": args.phase, "report": str(root / "report.json"), "status": run.report["status"]}
        print(json.dumps(result, ensure_ascii=False))
        return 0
    except Exception as error:
        failure = {"ok": False, "error": error.code if isinstance(error, CanaryError) else type(error).__name__}
        if isinstance(error, CanaryError) and error.detail is not None:
            failure["detail"] = error.detail
        print(json.dumps(failure))
        return 2


if __name__ == "__main__":
    sys.exit(main())
