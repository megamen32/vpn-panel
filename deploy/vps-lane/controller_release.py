#!/usr/bin/env python3
"""Build an exact Git revision and replace only the existing VPS lane controller.

The legacy install.py provisions transport, capture rules and private topology.
This entrypoint preserves those services and uses their current image. Run
--inspect --host PROFILE, review that JSON, then pass it to --apply together with
--repo, --source-revision and --planner. No live action is the default.
"""
from __future__ import annotations

import argparse
import base64
import copy
from datetime import datetime
import fcntl
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import shlex
import socket
import stat
import subprocess
import sys
import tempfile
import time
import urllib.parse

SCHEMA = "bez.vps-lane-release.v1"
LABEL = "com.bez.vps-lane.release"
CONTROLLER, XRAY, CAPTURE = "vps-lane-controller", "vps-lane-xray", "vps-lane-capture"
MAX_ARTIFACT = 64 * 1024 * 1024
CONFIG_FILES = ("config.json", "targets.json", "tail-config.json", "capture.sh")
ARTIFACTS = ("controller", "bez-plan")


def fail(message):
    raise RuntimeError(message)


def digest(value):
    return hashlib.sha256(value).hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def regular(path, *, absent=False, limit=MAX_ARTIFACT):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        if absent:
            return None
        raise
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            fail("release input is not a bounded regular file")
        with os.fdopen(fd, "rb", closefd=False) as source:
            value = source.read(limit + 1)
        if len(value) > limit:
            fail("release input exceeds limit")
        return value, info
    finally:
        os.close(fd)


def file_hash(path):
    value = regular(path, absent=True)
    return digest(value[0]) if value else None


def sync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def atomic(path, value, mode=0o600):
    regular(path, absent=True)
    fd, temporary = tempfile.mkstemp(prefix=".lane-release-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as output:
            os.fchmod(output.fileno(), mode)
            output.write(value)
            output.flush()
            os.fsync(output.fileno())
        regular(path, absent=True)
        os.replace(temporary, path)
        sync_dir(path.parent)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def create_absent(path, value, mode=0o600):
    """Publish an absent-only file without replacing a concurrently added owner."""
    fd, temporary = tempfile.mkstemp(prefix=".lane-release-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as output:
            os.fchmod(output.fileno(), mode)
            output.write(value)
            output.flush()
            os.fsync(output.fileno())
        # link(), unlike replace(), provides an atomic absent-name reservation.
        os.link(temporary, path, follow_symlinks=False)
        os.unlink(temporary)
        sync_dir(path.parent)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def private_directory(path):
    try:
        path.mkdir(mode=0o700)
        sync_dir(path.parent)
    except FileExistsError:
        pass
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) & 0o077:
        fail("release directory must be owned and private")


class DockerConnection(http.client.HTTPConnection):
    def __init__(self, path, timeout):
        super().__init__("localhost", timeout=timeout)
        self.path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.path)


class Docker:
    """Finite requests through the already-authorized local Docker socket."""
    def __init__(self, path="/var/run/docker.sock"):
        self.path = path
        self.version = ""
        version = self.request("GET", "/version")
        api = version.get("ApiVersion", "")
        if not re.fullmatch(r"1\.\d{2,3}", api):
            fail("Docker API version is unavailable")
        self.version = "/v" + api

    def request(self, method, path, body=None, *, timeout=6, raw=False, missing=False):
        connection = DockerConnection(self.path, timeout)
        try:
            encoded = None if body is None else canonical(body)
            connection.request(method, self.version + path, encoded,
                               {"Content-Type": "application/json"} if encoded else {})
            response = connection.getresponse()
            value = response.read(2 * 1024 * 1024 + 1)
            if len(value) > 2 * 1024 * 1024:
                fail("Docker response exceeds limit")
            if response.status == 404 and missing:
                return None
            if response.status not in (200, 201, 204, 304):
                fail(f"Docker {method} request failed ({response.status})")
            return value if raw else json.loads(value) if value else None
        finally:
            connection.close()

    def inspect(self, ident):
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", ident):
            fail("invalid container identity")
        return self.request("GET", "/containers/" + ident + "/json", missing=True)

    def create(self, name, config):
        return self.request("POST", "/containers/create?name=" + urllib.parse.quote(name), config)

    def action(self, ident, action):
        return self.request("POST", f"/containers/{ident}/{action}")

    def remove(self, ident, *, volumes=False):
        return self.request("DELETE", f"/containers/{ident}?force=1&v={int(volumes)}")


def container_identity(row):
    if row is None:
        fail("required lane container is missing")
    state = row["State"]
    spec = {key: row.get(key) for key in ("Config", "HostConfig", "Mounts")}
    # Docker may enumerate effective mounts in a different order on each read.
    # Keep every complete record, including duplicates; only order is immaterial.
    spec["Mounts"] = sorted(spec["Mounts"], key=canonical)
    return {"id": row["Id"], "image": row["Image"], "started_at": state["StartedAt"],
            "running": state["Running"], "restart_count": row["RestartCount"],
            "spec_sha256": digest(canonical(spec))}


def profile_binding(profile):
    if set(profile) != {"name", "folder", "mount", "arch", "ssh", "needs_sudo"}:
        fail("invalid selected host profile")
    if profile["arch"] not in ("amd64", "arm64") or type(profile["needs_sudo"]) is not bool:
        fail("invalid selected host architecture")
    if not all(isinstance(profile[key], str) and profile[key] for key in ("name", "folder", "mount")):
        fail("invalid selected host paths")
    if not all(Path(profile[key]).is_absolute() for key in ("folder", "mount")):
        fail("lane directories must be absolute")
    return digest(canonical(profile))


def inspect_release(docker, profile):
    controller = docker.inspect(CONTROLLER)
    if controller is None or controller["HostConfig"]["NetworkMode"] != "host":
        fail("existing host-network controller is required")
    lane = [m for m in controller["Mounts"] if m["Destination"] == "/lane"]
    if len(lane) != 1 or lane[0]["Type"] != "bind" or lane[0]["Source"] != profile["mount"] or lane[0]["RW"]:
        fail("controller mount differs from selected host profile")
    if controller["Config"].get("Entrypoint") != ["/lane/controller"]:
        fail("existing controller entrypoint differs")
    if controller["Config"].get("User", "") not in ("", "0", "root", "0:0", "root:root"):
        fail("existing controller user does not match the private state owner")
    rows = {name: container_identity(docker.inspect(name)) for name in (CONTROLLER, XRAY, CAPTURE)}
    if not all(row["running"] for row in rows.values()) or rows[CONTROLLER]["image"] != rows[XRAY]["image"]:
        fail("current lane containers are not running on the expected image")
    folder = Path(profile["folder"])
    return {"schema": SCHEMA, "profile_sha256": profile_binding(profile), "hostname": socket.gethostname(),
            "containers": rows, "files": {name: file_hash(folder / name) for name in CONFIG_FILES + ARTIFACTS}}


def transport_unchanged(docker, profile, expected):
    if socket.gethostname() != expected["hostname"] or profile_binding(profile) != expected["profile_sha256"]:
        fail("selected host binding changed")
    for name in (XRAY, CAPTURE):
        if container_identity(docker.inspect(name)) != expected["containers"][name]:
            fail("transport generation changed during controller release")
    for name in CONFIG_FILES:
        if file_hash(Path(profile["folder"]) / name) != expected["files"][name]:
            fail("private lane topology changed during controller release")


def owned(row, token, image, mount, *, names):
    return bool(row and row["Name"].lstrip("/") in names and row["Image"] == image
                and row["Config"].get("Labels", {}).get(LABEL) == token
                and any(m["Type"] == "bind" and m["Source"] == mount and m["Destination"] in ("/candidate", "/lane")
                        and not m["RW"] for m in row["Mounts"]))


def remove_owned(docker, ident, token, image, mount, *, names, volumes=False):
    row = docker.inspect(ident)
    if row is None:
        return
    if not owned(row, token, image, mount, names=names):
        fail("container cleanup refused changed ownership")
    try:
        docker.remove(ident, volumes=volumes)
    except Exception:
        if docker.inspect(ident) is not None:
            raise
    if docker.inspect(ident) is not None:
        fail("container cleanup could not confirm absence")


class AdmissionCleanupError(RuntimeError):
    def __init__(self, ident, primary, cleanup):
        self.container_id = ident
        super().__init__(f"admission cleanup failed for {ident}; primary={primary}; cleanup={cleanup}")


def create_owned(docker, name, config, token, mount):
    if docker.inspect(name) is not None:
        fail("candidate container name is already occupied")
    ident = None
    try:
        result = docker.create(name, config)
        ident = result["Id"]
    except Exception:
        # A timed-out POST may have created the container. Never clean by name.
        row = docker.inspect(name)
        if not owned(row, token, config["Image"], mount, names={name}):
            raise
        ident = row["Id"]
    row = docker.inspect(ident)
    if not owned(row, token, config["Image"], mount, names={name}):
        fail("created candidate identity could not be verified")
    return ident


def log_bytes(value):
    output = bytearray()
    while value:
        if len(value) < 8 or value[0] not in (1, 2) or value[1:4] != b"\0\0\0":
            fail("invalid Docker log framing")
        length = int.from_bytes(value[4:8], "big")
        if len(value) < 8 + length:
            fail("truncated Docker log framing")
        output.extend(value[8:8 + length])
        value = value[8 + length:]
        if len(output) > 16 * 1024:
            fail("engine metadata exceeds limit")
    return bytes(output)


def validate_metadata(value, kind, revision):
    if (not isinstance(value, dict) or type(value.get("schema_version")) is not int
            or value["schema_version"] != 1 or value.get("engine") != kind
            or value.get("source_revision") != revision
            or not isinstance(value.get("families"), list) or "ordered_lane" not in value["families"]):
        fail("engine source or ordered-lane capability differs from release")


def admit(docker, stage_mount, token, image, artifact, revision):
    name = "vps-lane-admission-" + token + "-" + artifact
    config = {"Image": image, "Entrypoint": ["/candidate/" + artifact], "Cmd": ["engine-version", "--json"],
              "Labels": {LABEL: token}, "HostConfig": {"NetworkMode": "none", "ReadonlyRootfs": True,
              "CapDrop": ["ALL"], "Mounts": [{"Type": "bind", "Source": stage_mount, "Target": "/candidate", "ReadOnly": True}]}}
    ident = create_owned(docker, name, config, token, stage_mount)
    primary = None
    try:
        docker.action(ident, "start")
        deadline = time.monotonic() + 6
        while True:
            row = docker.inspect(ident)
            if not owned(row, token, image, stage_mount, names={name}):
                fail("admission ownership changed")
            if not row["State"]["Running"]:
                if row["State"].get("ExitCode") != 0:
                    fail("engine metadata command failed in current image")
                break
            if time.monotonic() >= deadline:
                fail("engine metadata command timed out")
            time.sleep(0.1)
        raw = docker.request("GET", f"/containers/{ident}/logs?stdout=1&stderr=1", raw=True)
        metadata = json.loads(log_bytes(raw))
        validate_metadata(metadata, "bez-vps-lane-adapter" if artifact == "controller" else "bez-autoheal", revision)
        return metadata
    except Exception as error:
        primary = type(error).__name__ + ": " + str(error)
        raise
    finally:
        try:
            remove_owned(docker, ident, token, image, stage_mount, names={name}, volumes=True)
        except Exception as cleanup:
            raise AdmissionCleanupError(ident, primary, type(cleanup).__name__ + ": " + str(cleanup)) from cleanup


def candidate_config(original, profile, state_mount, token):
    config = copy.deepcopy(original["Config"])
    host = copy.deepcopy(original["HostConfig"])
    if host.get("AutoRemove") or host.get("VolumesFrom"):
        fail("unsupported current controller lifecycle")
    mounts = []
    for item in original["Mounts"]:
        if item["Destination"] == "/state":
            if item["Type"] != "bind" or item["Source"] != state_mount or not item["RW"]:
                fail("existing planner state mount differs")
            continue
        if item["Type"] not in ("bind", "volume"):
            fail("unsupported current controller mount")
        mount = {"Type": item["Type"], "Source": item.get("Name") if item["Type"] == "volume" else item["Source"],
                 "Target": item["Destination"], "ReadOnly": not item["RW"]}
        if item["Type"] == "bind" and item.get("Propagation"):
            mount["BindOptions"] = {"Propagation": item["Propagation"]}
        mounts.append(mount)
    mounts.append({"Type": "bind", "Source": state_mount, "Target": "/state", "ReadOnly": False})
    host["Binds"], host["Mounts"] = None, mounts
    config["Image"] = original["Image"]
    config["HostConfig"] = host
    config["Labels"] = {**(config.get("Labels") or {}), LABEL: token}
    overrides = {"BEZ_PLAN_BIN": "/lane/bez-plan", "BEZ_PLAN_STATE_DIR": "/state", "BEZ_RELEASE_ID": token}
    config["Env"] = [item for item in config.get("Env", []) if item.partition("=")[0] not in overrides]
    config["Env"].extend(key + "=" + value for key, value in overrides.items())
    return config


def started_ms(row):
    value = row["State"]["StartedAt"]
    match = re.fullmatch(r"([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2})"
                         r"(?:\.([0-9]{1,9}))?(Z|[+-][0-9]{2}:[0-9]{2})", value) if isinstance(value, str) else None
    if match is None:
        fail("invalid Docker container start timestamp")
    # Python before 3.11 rejects Docker's nanosecond fractions. Validate every
    # digit first, then convert the fraction with integer millisecond precision.
    base = datetime.fromisoformat(match[1] + match[3].replace("Z", "+00:00"))
    nanoseconds = int((match[2] or "").ljust(9, "0"))
    return int(base.timestamp()) * 1000 + nanoseconds // 1_000_000


def private_state(path, *, absent=True):
    value = regular(path, absent=absent, limit=4 * 1024 * 1024)
    if value is not None:
        info = value[1]
        if info.st_uid != os.geteuid() or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o600:
            fail("planner state must be owner-only and single-link")
    return value


def acceptance(docker, ident, profile, token, image, revision, targets, state_dir, expected, timeout=30):
    deadline = time.monotonic() + timeout
    initial = None
    while time.monotonic() < deadline:
        row = docker.inspect(ident)
        if (not owned(row, token, image, profile["mount"], names={CONTROLLER})
                or not row["State"]["Running"] or row["RestartCount"] != 0):
            fail("replacement controller is not the unchanged running candidate")
        identity = container_identity(row)
        if initial is None:
            initial = identity
        elif identity != initial:
            fail("replacement controller restarted during acceptance")
        reports = []
        for target in targets:
            value = private_state(state_dir / (target["Name"] + ".status.json"))
            if value is None:
                break
            try:
                report = json.loads(value[0])
            except json.JSONDecodeError:
                break
            if (not isinstance(report, dict) or type(report.get("schema_version")) is not int
                    or report["schema_version"] != 1 or report.get("engine") != "bez-vps-lane-adapter"
                    or report.get("source_revision") != revision or report.get("release_id") != token
                    or report.get("target") != target["Name"] or report.get("planner_family") != "ordered_lane"
                    or type(report.get("checked_at_ms")) is not int
                    or not started_ms(row) <= report["checked_at_ms"] <= int(time.time() * 1000) + 1000
                    or report.get("observed_current") not in target["Tags"]
                    or type(report.get("current_is_override")) is not bool):
                break
            reports.append(report)
        if len(reports) == len(targets):
            transport_unchanged(docker, profile, expected)
            if container_identity(docker.inspect(CONTROLLER)) != initial:
                fail("replacement controller name or generation changed at acceptance")
            return reports
        time.sleep(0.2)
    fail("replacement did not complete a verified shared-engine round for every target")


def validate_targets(value):
    if not isinstance(value, list) or not 1 <= len(value) <= 32:
        fail("invalid existing lane targets")
    names = set()
    for target in value:
        name, tags = target.get("Name"), target.get("Tags")
        if (not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", name)
                or name in (".", "..") or name in names or not isinstance(tags, list) or not 1 <= len(tags) <= 32
                or not all(isinstance(tag, str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", tag) for tag in tags)):
            fail("invalid existing lane target identity")
        if len(set(tags)) != len(tags):
            fail("duplicate lane target route")
        names.add(name)
    return value


def validate_tail_config(value):
    if not isinstance(value, dict) or set(value) != {"routes", "direct"}:
        fail("invalid canonical tail configuration")
    routes, direct = value["routes"], value["direct"]
    tailnet = ipaddress.ip_network("100.64.0.0/10")
    if not isinstance(routes, dict) or not 1 <= len(routes) <= 32 or not isinstance(direct, dict) or len(direct) > 32:
        fail("invalid canonical tail route count")
    try:
        for source, target in routes.items():
            if not isinstance(source, str) or not isinstance(target, str):
                fail("invalid canonical tail route address")
            ipaddress.ip_address(source)
            if ipaddress.ip_address(target) not in tailnet:
                fail("canonical tail destination must remain in the tailnet")
        for address, ports in direct.items():
            if (not isinstance(address, str) or ipaddress.ip_address(address) not in tailnet
                    or not isinstance(ports, list) or not 1 <= len(ports) <= 64
                    or not all(isinstance(port, str) and re.fullmatch(r"[0-9]{1,5}", port)
                               and 1 <= int(port) <= 65535 for port in ports)):
                fail("invalid canonical direct tail allowlist")
    except ValueError as error:
        raise RuntimeError("invalid canonical tail IP address") from error
    return value


def derive_tail_migration(settings):
    """Use exactly the canonical fields already consumed by legacy install.py."""
    addresses = settings.get("addresses")
    if not isinstance(addresses, dict) or not 1 <= len(addresses) <= 32:
        fail("canonical vpsLane addresses are required for tail migration")
    routes, bindings = {}, {}
    for name, row in addresses.items():
        if (not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", name)
                or name in (".", "..") or not isinstance(row, (list, tuple)) or len(row) != 3
                or not all(isinstance(item, str) and item for item in row)):
            fail("invalid canonical vpsLane address entry")
        address, tail, _ = row
        if address in routes:
            fail("canonical vpsLane source addresses must be unique")
        routes[address], bindings[name] = tail, address
    config = validate_tail_config({"routes": routes, "direct": copy.deepcopy(settings.get("tailDirect", {}))})
    return {"config": config, "target_bindings": bindings}


def prepare_tail_config(original, expected, targets, migration):
    env = {}
    for item in original["Config"].get("Env", []):
        name, _, value = item.partition("=")
        if name in ("HAOS_TAIL", "VPN_LANE_TAIL_CONFIG"):
            if name in env:
                fail("ambiguous existing tail environment")
            env[name] = value
    default = "/lane/tail-config.json"
    needed = ((env.get("HAOS_TAIL") == "1" or "VPN_LANE_TAIL_CONFIG" in env)
              and env.get("VPN_LANE_TAIL_CONFIG", default) == default
              and expected["files"]["tail-config.json"] is None)
    if not needed:
        return None
    if not isinstance(migration, dict) or set(migration) != {"config", "target_bindings"}:
        fail("missing HAOS tail config requires canonical operatorTools.vpsLane migration")
    config = validate_tail_config(migration["config"])
    actual = {target["Name"]: target.get("IP") for target in targets}
    if (migration["target_bindings"] != actual or not all(isinstance(ip, str) for ip in actual.values())
            or set(config["routes"]) != set(actual.values())):
        fail("canonical tail routes differ from the inspected lane targets")
    return canonical(config) + b"\n"


def apply_remote(docker, profile, expected, receipt, artifacts, tail_migration=None):
    if receipt.get("schema") != SCHEMA or not re.fullmatch(r"[0-9a-f]{40}", receipt.get("source_revision", "")):
        fail("invalid immutable release receipt")
    for name in ARTIFACTS:
        if digest(artifacts[name]) != receipt["controller_sha256" if name == "controller" else "planner_sha256"]:
            fail("staged artifact hash differs from build receipt")
    if receipt["arch"] != profile["arch"] or inspect_release(docker, profile) != expected:
        fail("current lane generation differs from inspected host")
    folder = Path(profile["folder"])
    original = docker.inspect(expected["containers"][CONTROLLER]["id"])
    target_bytes = regular(folder / "targets.json", limit=1024 * 1024)[0]
    if digest(target_bytes) != expected["files"]["targets.json"]:
        fail("lane targets changed before canonical tail validation")
    targets = validate_targets(json.loads(target_bytes))
    tail_content = prepare_tail_config(original, expected, targets, tail_migration)
    migration_receipt = None if tail_content is None else {
        "source": "operatorTools.vpsLane", "before_sha256": None,
        "candidate_sha256": digest(tail_content), "targets_sha256": expected["files"]["targets.json"]}
    token_material = {"build": receipt, "before": expected}
    if migration_receipt:
        token_material["tail_config_migration"] = migration_receipt
    token = digest(canonical(token_material))[:24]
    root = folder / "controller-releases"
    private_directory(root)
    lock_fd = os.open(root / "release.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        if not stat.S_ISREG(os.fstat(lock_fd).st_mode):
            fail("release lock is not regular")
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if inspect_release(docker, profile) != expected:
            fail("lane changed while acquiring release lock")
        stage = root / token
        if stage.exists() or stage.is_symlink():
            fail("release attempt already has a journal; inspect it before any replay")
        private_directory(stage)
        state_dir = folder / "planner-state"
        private_directory(state_dir)
        state_mount = str(Path(profile["mount"]) / "planner-state")
        stage_mount = str(Path(profile["mount"]) / "controller-releases" / token)
        journal = {**receipt, "release_id": token, "before": expected, "status": "preparing", "candidate_id": None,
                   "previous_name": CONTROLLER + "-previous-" + token, "state_retained_on_rollback": True}
        if migration_receipt:
            journal["tail_config_migration"] = migration_receipt
        updates = {**artifacts, **({"tail-config.json": tail_content} if tail_content is not None else {})}
        journal["candidate_files"] = {name: digest(value) for name, value in updates.items()}
        runtime_expected = copy.deepcopy(expected)
        if tail_content is not None:
            runtime_expected["files"]["tail-config.json"] = digest(tail_content)
        def save():
            atomic(stage / "receipt.json", canonical(journal) + b"\n")
        save()
        for name, value in artifacts.items():
            atomic(stage / name, value, 0o755)
        if tail_content is not None:
            atomic(stage / "tail-config.json", tail_content, 0o600)
        old_id, image = original["Id"], original["Image"]
        for name in ["controller.lock"] + [target["Name"] + suffix for target in targets for suffix in (".json", ".status.json")]:
            private_state(state_dir / name)
        backup = {}
        for name in updates:
            value = regular(folder / name, absent=True)
            backup[name] = value
            if value:
                atomic(stage / (name + ".previous"), value[0], stat.S_IMODE(value[1].st_mode))
        candidate, installed = None, []
        candidate_name = CONTROLLER + "-candidate-" + token
        try:
            for name in ARTIFACTS:
                journal[name + "_metadata"] = admit(docker, stage_mount, token, image, name, receipt["source_revision"])
            transport_unchanged(docker, profile, expected)
            if inspect_release(docker, profile) != expected:
                fail("lane changed during candidate admission")
            candidate = create_owned(docker, candidate_name, candidate_config(original, profile, state_mount, token), token, profile["mount"])
            journal["candidate_id"] = candidate
            journal["status"] = "candidate_created"
            save()
            if inspect_release(docker, profile) != expected:
                fail("lane changed immediately before controller stop")
            # Stop only the exact old controller. Transport processes stay alive.
            try:
                docker.action(old_id, "stop?t=3")
            except Exception:
                if docker.inspect(old_id)["State"]["Running"]:
                    raise
            if docker.inspect(old_id)["State"]["Running"] or docker.inspect(CONTROLLER)["Id"] != old_id:
                fail("old controller did not stop under its original name")
            transport_unchanged(docker, profile, expected)
            for name, value in updates.items():
                if file_hash(folder / name) != expected["files"][name]:
                    fail("controller artifact changed before replacement")
                installed.append(name)
                if name == "tail-config.json":
                    create_absent(folder / name, value, 0o600)
                else:
                    atomic(folder / name, value, 0o755)
            # API errors can follow a completed rename; rollback reconciles IDs.
            docker.action(old_id, "rename?name=" + journal["previous_name"])
            docker.action(candidate, "rename?name=" + CONTROLLER)
            journal["status"] = "starting"
            save()
            docker.action(candidate, "start")
            journal["readiness"] = acceptance(docker, candidate, profile, token, image, receipt["source_revision"], targets, state_dir, runtime_expected)
            if any(file_hash(folder / name) != digest(value) for name, value in updates.items()):
                fail("candidate artifacts changed during acceptance")
            journal["status"] = "installed"
            save()
            return journal
        except Exception as error:
            journal["failure"] = type(error).__name__ + ": " + str(error)
            conflicts = (["admission container cleanup unconfirmed: " + error.container_id]
                         if isinstance(error, AdmissionCleanupError) else [])
            try:
                live = docker.inspect(CONTROLLER)
                if live and live["Id"] not in (old_id, candidate):
                    fail("later controller owner occupies the canonical name")
                if candidate:
                    remove_owned(docker, candidate, token, image, profile["mount"], names={candidate_name, CONTROLLER})
                old = docker.inspect(old_id)
                if (old is None or old["Image"] != image or old["Name"].lstrip("/") not in (CONTROLLER, journal["previous_name"])
                        or container_identity(old)["spec_sha256"] != expected["containers"][CONTROLLER]["spec_sha256"]):
                    fail("original controller ownership changed before rollback")
                for name in reversed(installed):
                    current_hash = file_hash(folder / name)
                    if current_hash == expected["files"][name]:
                        continue
                    if current_hash != digest(updates[name]):
                        fail("later artifact owner prevents rollback")
                    value = backup[name]
                    if value is None:
                        (folder / name).unlink()
                        sync_dir(folder)
                    else:
                        atomic(folder / name, value[0], stat.S_IMODE(value[1].st_mode))
                if old["Name"].lstrip("/") != CONTROLLER:
                    docker.action(old_id, "rename?name=" + CONTROLLER)
                if not old["State"]["Running"]:
                    docker.action(old_id, "start")
                restored = docker.inspect(CONTROLLER)
                if restored is None or restored["Id"] != old_id or not restored["State"]["Running"]:
                    fail("original controller was not restored")
                transport_unchanged(docker, profile, expected)
            except Exception as rollback_error:
                conflicts.append(type(rollback_error).__name__ + ": " + str(rollback_error))
            journal["rollback_conflicts"] = conflicts
            journal["status"] = "rollback_conflict" if conflicts else "rolled_back"
            save()
            raise RuntimeError("controller release failed; " + journal["status"] + "; receipt=" + str(stage / "receipt.json")) from error
    finally:
        os.close(lock_fd)


def static_elf(value, arch):
    if len(value) < 64 or value[:6] != b"\x7fELF\x02\x01" or int.from_bytes(value[18:20], "little") != {"amd64": 62, "arm64": 183}[arch]:
        fail("artifact does not match the selected Linux architecture")
    offset = int.from_bytes(value[32:40], "little")
    size, count = int.from_bytes(value[54:56], "little"), int.from_bytes(value[56:58], "little")
    if size < 56 or count > 256 or offset + size * count > len(value):
        fail("invalid ELF program headers")
    if any(int.from_bytes(value[offset + i * size:offset + i * size + 4], "little") == 3 for i in range(count)):
        fail("controller and planner must not depend on a dynamic loader")


def build(repo, revision, planner, arch):
    if not re.fullmatch(r"[0-9a-f]{40}", revision):
        fail("an exact reviewed Git commit is required")
    commit = subprocess.run(["git", "-C", str(repo), "rev-parse", revision + "^{commit}"], capture_output=True, timeout=5, check=True).stdout.decode().strip()
    if commit != revision:
        fail("source revision does not identify an exact commit")
    source = {}
    for name in ("controller.go", "tail.go"):
        source[name] = subprocess.run(["git", "-C", str(repo), "show", revision + ":deploy/vps-lane/" + name], capture_output=True, timeout=5, check=True).stdout
        if not 0 < len(source[name]) <= 1024 * 1024:
            fail("controller source exceeds limit")
    with tempfile.TemporaryDirectory(prefix="bez-lane-build-") as temporary:
        directory = Path(temporary)
        for name, value in source.items():
            (directory / name).write_bytes(value)
        env = {**os.environ, "GOOS": "linux", "GOARCH": arch, "CGO_ENABLED": "0", "GO111MODULE": "off", "GOWORK": "off", "GOTOOLCHAIN": "local", "GOFLAGS": "", "GOMAXPROCS": "2"}
        subprocess.run(["go", "build", "-p=2", "-trimpath", "-buildvcs=false", "-ldflags", "-X main.sourceRevision=" + revision,
                        "-o", "controller", "controller.go", "tail.go"], cwd=directory, env=env, timeout=120, check=True)
        artifacts = {"controller": regular(directory / "controller")[0], "bez-plan": regular(planner)[0]}
    for value in artifacts.values():
        static_elf(value, arch)
    receipt = {"schema": SCHEMA, "source_revision": revision, "arch": arch,
               "controller_sha256": digest(artifacts["controller"]), "planner_sha256": digest(artifacts["bez-plan"]),
               "controller_source_sha256": digest(source["controller.go"]), "tail_source_sha256": digest(source["tail.go"])}
    return receipt, artifacts


def load_profile_settings(name):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
    from operator_config import section
    settings = section("vpsLane")
    row = settings.get("hosts", {}).get(name)
    if not isinstance(row, dict) or not isinstance(row.get("ssh"), list) or not row["ssh"] or not all(isinstance(x, str) and x for x in row["ssh"]):
        fail("selected operator vpsLane host must already be configured")
    value = {"name": name, "folder": row["folder"], "mount": row["mount"], "arch": row["arch"], "ssh": row["ssh"], "needs_sudo": row.get("needsSudo", False)}
    profile_binding(value)
    return value, settings, row


def load_profile(name):
    return load_profile_settings(name)[0]


def remote(payload):
    if os.geteuid() != 0:
        fail("controller release requires the existing host root authority")
    profile = payload["profile"]
    profile_binding(profile)
    docker = Docker()
    if payload["operation"] == "inspect":
        result = inspect_release(docker, profile)
    else:
        artifacts = {name: base64.b64decode(value, validate=True) for name, value in payload["artifacts"].items()}
        if set(artifacts) != set(ARTIFACTS) or any(len(value) > MAX_ARTIFACT for value in artifacts.values()):
            fail("invalid release bundle")
        result = apply_remote(docker, profile, payload["expected"], payload["receipt"], artifacts, payload.get("tail_migration"))
    print(json.dumps(result, sort_keys=True))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--inspect", action="store_true")
    action.add_argument("--apply", action="store_true")
    parser.add_argument("--host", required=True)
    parser.add_argument("--repo", type=Path)
    parser.add_argument("--source-revision")
    parser.add_argument("--planner", type=Path)
    parser.add_argument("--expected", type=Path)
    args = parser.parse_args()
    profile, settings, host_settings = load_profile_settings(args.host)
    payload = {"operation": "inspect", "profile": profile}
    if args.apply:
        if not all((args.repo, args.source_revision, args.planner, args.expected)):
            parser.error("--apply requires --repo --source-revision --planner --expected")
        expected = json.loads(regular(args.expected, limit=1024 * 1024)[0])
        receipt, artifacts = build(args.repo, args.source_revision, args.planner, profile["arch"])
        payload.update(operation="apply", expected=expected, receipt=receipt,
                       artifacts={name: base64.b64encode(value).decode() for name, value in artifacts.items()},
                       tail_migration=derive_tail_migration(settings) if host_settings.get("userspaceTailnet") is True else None)
    own = regular(Path(__file__), limit=256 * 1024)[0].decode()
    program = "namespace={'__name__':'lane_release_remote'}\nexec(" + repr(own) + ",namespace)\nnamespace['remote'](" + repr(payload) + ")\n"
    command = ["sudo", "-n", "python3", "-"] if profile["needs_sudo"] else ["python3", "-"]
    result = subprocess.run(["ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-o", "ConnectTimeout=5",
                             *profile["ssh"], shlex.join(command)], input=program.encode(), capture_output=True, timeout=180)
    if result.stdout:
        sys.stdout.buffer.write(result.stdout)
    if result.returncode:
        sys.stderr.buffer.write(result.stderr[-16384:])
        fail("remote release did not report success; reconcile its journal before replay")


if __name__ == "__main__":
    main()
