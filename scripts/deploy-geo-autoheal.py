#!/usr/bin/env python3
"""Install the server-100 geo gateway bundle with revision guards and rollback.

Build `bez` from an immutable source archive before invoking this entry point.
No topology, registry credentials, Xray configuration or persistent scores are
changed. --inspect emits the exact installed manifest required by --apply.
"""
from __future__ import annotations

import argparse
import ast
from datetime import datetime, timezone
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import stat
import subprocess
import tempfile
import time
import urllib.request

SERVICE = "proxy5-auto-us.service"
LIB = Path("/usr/local/lib/vpn-panel")
FILES = {
    LIB / "proxy5_auto_gateway.py": "scripts/proxy5_auto_gateway.py",
    LIB / "geo_gateway_adapter.py": "scripts/geo_gateway_adapter.py",
    LIB / "telegram_gateway_adapter.py": "scripts/telegram_gateway_adapter.py",
    LIB / "telegram-transparent-lane.json": "deploy/server-88/telegram-transparent-lane.json",
    LIB / "bez-autoheal": None,
    Path("/usr/lib/vpn-panel/plan-adapter.sh"): "deploy/shared/bez-plan-adapter.sh",
    LIB / "telegram-lane-self-heal.sh": "scripts/telegram-lane-self-heal.sh",
    Path("/etc/systemd/system") / SERVICE: "deploy/server-100/systemd/" + SERVICE,
}


def regular_file(path, *, missing_ok=False):
    """Admit an owned ordinary file without following links or waiting on FIFOs."""
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except FileNotFoundError as error:
        if missing_ok:
            return None
        raise RuntimeError("Release file is missing: " + str(path)) from error
    except OSError as error:
        raise RuntimeError("Release path is not an accessible regular file: " + str(path)) from error
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode):
            raise RuntimeError("Release path is not a regular file: " + str(path))
        source = os.fdopen(descriptor, "rb")
        descriptor = None
        with source:
            return source.read(), info
    finally:
        if descriptor is not None:
            os.close(descriptor)


def sha(path):
    value = regular_file(path, missing_ok=True)
    return hashlib.sha256(value[0]).hexdigest() if value is not None else None


def installed_manifest(targets=FILES):
    return {str(path): sha(path) for path in targets}


def validate_engine_identity(metadata, revision):
    families = {"regional", "local_repair", "dual_edge", "openai_route", "codex_route", "geo_route"}
    if (not isinstance(metadata, dict) or type(metadata.get("schema_version")) is not int
            or metadata["schema_version"] != 1 or metadata.get("engine") != "bez-autoheal"
            or metadata.get("source_revision") != revision
            or not isinstance(metadata.get("families"), list)
            or not all(isinstance(item, str) for item in metadata["families"])
            or not families <= set(metadata["families"])
            or not isinstance(metadata.get("capabilities"), list)
            or "durable_path_sync" not in metadata["capabilities"]
            or metadata.get("geo_max_input_bytes", 0) != 4 * 1024 * 1024):
        raise RuntimeError("Rust engine identity or required shared capabilities do not match this release")
    return metadata


def assert_manifest(expected, targets=FILES):
    if installed_manifest(targets) != expected:
        raise RuntimeError("Installed bundle changed since inspection; refusing replacement")


def atomic_install(path, source, mode, owner=None):
    content = regular_file(source)[0]
    regular_file(path, missing_ok=True)
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(prefix=".geo-autoheal-", dir=path.parent)
    try:
        with os.fdopen(descriptor, "wb") as output:
            output.write(content)
            output.flush()
            os.fsync(output.fileno())
        os.chmod(temporary, mode)
        if owner is not None:
            os.chown(temporary, *owner)
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def rollback(changed, candidates, backup, before, metadata=None):
    """Restore only our own revisions, preserving any subsequent deployment."""
    conflicts = []
    for path in reversed(changed):
        try:
            matches = sha(path) == candidates[str(path)]
        except RuntimeError:
            matches = False
        if not matches:
            conflicts.append(str(path))
            continue
        if before[str(path)] is None:
            path.unlink()
        else:
            saved = backup / path.name
            original = (metadata or {}).get(str(path))
            atomic_install(path, saved, original["mode"] if original else saved.stat().st_mode & 0o777,
                           (original["uid"], original["gid"]) if original else None)
    return conflicts


def restart():
    subprocess.run(["systemctl", "daemon-reload"], check=True, timeout=15)
    subprocess.run(["systemctl", "restart", SERVICE], check=True, timeout=25)


def wait_ready(timeout=110):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen("http://127.0.0.1:21181/status", timeout=3) as response:
                status = json.load(response)
            telegram = status.get("telegram", {})
            geo = status.get("geoEngine") or {}
            if (all(status.get("groups", {}).get(group, {}).get("ready") for group in ("US", "DE", "FI", "WORLD"))
                    and geo.get("engine") == "bez-domain" and geo.get("ready") is True and not geo.get("error")
                    and telegram.get("enabled") and telegram.get("ready")
                    and telegram.get("engine") == "bez-domain" and not status.get("refreshError")):
                return {"groups": {group: value["ready"] for group, value in status["groups"].items()},
                        "telegram": telegram, "geoEngine": geo, "stale": status.get("stale"),
                        "persistenceError": status.get("persistenceError")}
        except (OSError, ValueError):
            pass
        time.sleep(2)
    raise RuntimeError("Gateway bundle did not pass shared geographic and Telegram readiness")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inspect", action="store_true")
    parser.add_argument("--source", type=Path)
    parser.add_argument("--engine", type=Path)
    parser.add_argument("--revision")
    parser.add_argument("--expected-manifest", type=Path)
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args()
    if args.inspect:
        print(json.dumps(installed_manifest(), indent=2))
        return
    if not args.source or not args.engine or not args.revision or not re.fullmatch(r"[0-9a-f]{40}", args.revision):
        parser.error("--source, --engine and a full --revision are required")
    sources = {path: args.source / relative if relative else args.engine for path, relative in FILES.items()}
    for source in sources.values():
        regular_file(source)
    for source in (path for path in sources.values() if path.suffix == ".py"):
        ast.parse(regular_file(source)[0].decode(), filename=str(source))
    for source in (path for path in sources.values() if path.suffix == ".sh"):
        subprocess.run(["bash", "-n"], input=regular_file(source)[0], check=True, timeout=5)
    json.loads(regular_file(args.source / "deploy/server-88/telegram-transparent-lane.json")[0])
    identity = subprocess.run([str(args.engine.resolve()), "engine-version", "--json"],
                              stdin=subprocess.DEVNULL, text=True, capture_output=True, timeout=3,
                              env={**os.environ, "TOKIO_WORKER_THREADS": "2"}, check=True)
    if len(identity.stdout.encode()) > 16 * 1024:
        raise RuntimeError("Rust engine identity response exceeds limit")
    engine_identity = validate_engine_identity(json.loads(identity.stdout), args.revision)
    result = subprocess.run([str(args.engine.resolve()), "gateway-plan", "--json"],
                            input=json.dumps({"schema_version": 1, "now_ms": int(time.time() * 1000),
                                              "current": None, "candidates": []}),
                            text=True, capture_output=True, timeout=5,
                            env={**os.environ, "TOKIO_WORKER_THREADS": "2"}, check=True)
    plan = json.loads(result.stdout)
    if plan.get("schema_version") != 1 or plan.get("selected") is not None or plan.get("eligible") != []:
        raise RuntimeError("Rust engine does not support the gateway plan contract")
    from geo_gateway_adapter import GeoGatewayAdapter, milliseconds
    geographic = GeoGatewayAdapter(str(args.engine.resolve()))
    geographic.set_candidates({})
    geo_plan = geographic.plan("view", milliseconds(time.time()), 24)
    if geo_plan is None or geographic.error or geo_plan["best_id"] is not None:
        raise RuntimeError("Rust engine does not support the geographic plan contract")
    candidate_hashes = {str(path): sha(source) for path, source in sources.items()}
    if not args.apply:
        print(json.dumps({"revision": args.revision, "candidate": candidate_hashes,
                          "installed": installed_manifest(), "engine": engine_identity, "applied": False}, indent=2))
        return
    if os.geteuid() != 0 or socket.gethostname() not in ("vpnuser-server-100", "server-100"):
        raise RuntimeError("Apply is limited to root on server-100")
    if not args.expected_manifest:
        parser.error("--apply requires an inspected --expected-manifest")
    expected = json.loads(args.expected_manifest.read_text())
    with open("/run/lock/vpn-panel-geo-autoheal.lock", "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        assert_manifest(expected)
        subprocess.run(["systemd-analyze", "verify", str(args.source / FILES[Path("/etc/systemd/system") / SERVICE])],
                       check=True, timeout=20)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        backup = Path("/var/backups/vpn-panel") / ("geo-autoheal-" + stamp)
        backup.mkdir(mode=0o700)
        metadata = {}
        for path in FILES:
            original = regular_file(path, missing_ok=True)
            if original is not None:
                content, info = original
                metadata[str(path)] = {"mode": info.st_mode & 0o777, "uid": info.st_uid, "gid": info.st_gid}
                saved = backup / path.name
                saved.write_bytes(content)
                saved.chmod(info.st_mode & 0o777)
                os.utime(saved, ns=(info.st_atime_ns, info.st_mtime_ns))
        receipt = {"sourceRevision": args.revision, "engine": engine_identity, "before": expected, "candidate": candidate_hashes,
                   "beforeMetadata": metadata, "backup": str(backup), "status": "installing"}
        receipt_path = backup / "receipt.json"
        receipt_path.write_text(json.dumps(receipt, indent=2) + "\n")
        changed = []
        try:
            for path, source in sources.items():
                if sha(path) != expected[str(path)] or sha(source) != candidate_hashes[str(path)]:
                    raise RuntimeError("Source or target changed during release")
                atomic_install(path, source, 0o755 if path.name == "bez-autoheal" or path.suffix == ".sh" else 0o644)
                changed.append(path)
            restart()
            receipt["readiness"] = wait_ready()
            receipt["installed"] = installed_manifest()
            assert_manifest(candidate_hashes)
            receipt["status"] = "installed"
        except Exception as error:
            receipt["rollbackConflicts"] = rollback(changed, candidate_hashes, backup, expected, metadata)
            if changed and not receipt["rollbackConflicts"]:
                restart()
            receipt["status"] = "rollback_conflict" if receipt["rollbackConflicts"] else "rolled_back" if changed else "aborted"
            receipt["error"] = type(error).__name__
            raise
        finally:
            receipt_path.write_text(json.dumps(receipt, indent=2) + "\n")
            print(json.dumps(receipt, indent=2))


if __name__ == "__main__":
    main()
