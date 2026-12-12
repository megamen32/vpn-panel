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
import shutil
import socket
import subprocess
import tempfile
import time
import urllib.request

SERVICE = "proxy5-auto-us.service"
LIB = Path("/usr/local/lib/vpn-panel")
FILES = {
    LIB / "proxy5_auto_gateway.py": "scripts/proxy5_auto_gateway.py",
    LIB / "telegram_gateway_adapter.py": "scripts/telegram_gateway_adapter.py",
    LIB / "telegram-transparent-lane.json": "deploy/server-88/telegram-transparent-lane.json",
    LIB / "bez-autoheal": None,
    Path("/etc/systemd/system") / SERVICE: "deploy/server-100/systemd/" + SERVICE,
}


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest() if path.exists() else None


def installed_manifest(targets=FILES):
    return {str(path): sha(path) for path in targets}


def assert_manifest(expected, targets=FILES):
    if installed_manifest(targets) != expected:
        raise RuntimeError("Installed bundle changed since inspection; refusing replacement")


def atomic_install(path, source, mode, owner=None):
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(prefix=".geo-autoheal-", dir=path.parent)
    try:
        with os.fdopen(descriptor, "wb") as output:
            output.write(source.read_bytes())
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
        if sha(path) != candidates[str(path)]:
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
            if (all(status.get("groups", {}).get(group, {}).get("ready") for group in ("US", "DE", "FI", "WORLD"))
                    and telegram.get("enabled") and telegram.get("ready")
                    and telegram.get("engine") == "bez-domain" and not status.get("refreshError")):
                return {"groups": {group: value["ready"] for group, value in status["groups"].items()},
                        "telegram": telegram, "stale": status.get("stale"),
                        "persistenceError": status.get("persistenceError")}
        except (OSError, ValueError):
            pass
        time.sleep(2)
    raise RuntimeError("Gateway bundle did not pass regional and Telegram readiness")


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
        if not source.is_file():
            raise RuntimeError("Incomplete gateway release bundle: " + str(source))
    for source in (args.source / "scripts/proxy5_auto_gateway.py", args.source / "scripts/telegram_gateway_adapter.py"):
        ast.parse(source.read_text(), filename=str(source))
    json.loads((args.source / "deploy/server-88/telegram-transparent-lane.json").read_text())
    result = subprocess.run([str(args.engine.resolve()), "gateway-plan", "--json"],
                            input=json.dumps({"schema_version": 1, "now_ms": int(time.time() * 1000),
                                              "current": None, "candidates": []}),
                            text=True, capture_output=True, timeout=5,
                            env={**os.environ, "TOKIO_WORKER_THREADS": "2"}, check=True)
    plan = json.loads(result.stdout)
    if plan.get("schema_version") != 1 or plan.get("selected") is not None or plan.get("eligible") != []:
        raise RuntimeError("Rust engine does not support the gateway plan contract")
    candidate_hashes = {str(path): sha(source) for path, source in sources.items()}
    if not args.apply:
        print(json.dumps({"revision": args.revision, "candidate": candidate_hashes,
                          "installed": installed_manifest(), "applied": False}, indent=2))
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
            if path.exists():
                stat = path.stat()
                metadata[str(path)] = {"mode": stat.st_mode & 0o777, "uid": stat.st_uid, "gid": stat.st_gid}
                shutil.copy2(path, backup / path.name)
        receipt = {"sourceRevision": args.revision, "before": expected, "candidate": candidate_hashes,
                   "beforeMetadata": metadata, "backup": str(backup), "status": "installing"}
        receipt_path = backup / "receipt.json"
        receipt_path.write_text(json.dumps(receipt, indent=2) + "\n")
        changed = []
        try:
            for path, source in sources.items():
                if sha(path) != expected[str(path)] or sha(source) != candidate_hashes[str(path)]:
                    raise RuntimeError("Source or target changed during release")
                atomic_install(path, source, 0o755 if path.name == "bez-autoheal" else 0o644)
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
