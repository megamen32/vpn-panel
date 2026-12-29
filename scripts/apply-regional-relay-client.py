#!/usr/bin/env python3
"""Install one existing VPN Panel client's three regional relay assignments.

The canonical Xray config must come from bp-relays write:xray-relay-config after the
ordinary VPN Panel account/assignment operation. This helper changes only the
selected client's entries, leaving all existing runtime routes and users intact.
"""
import argparse
import copy
import datetime
import hashlib
import json
import os
from pathlib import Path
import shutil
import socket
import stat
import subprocess
import tempfile
import time
import uuid

TAGS = ("full-de-relay", "full-us-relay", "fi-helsinki-relay")
LEAF_TAGS = ("de-panel-auto", "us-panel-auto", "fi-panel-auto")
LIVE = Path("/etc/vpn-panel/xray-relay/config.json")
UNIT = "xray-ru-relays.service"
BACKUP_ROOT = Path("/var/backups/vpn-panel/router-autoheal-client")

def digest(data):
    return hashlib.sha256(data).hexdigest()

def one(items, predicate, label):
    matches = [x for x in items if predicate(x)]
    if len(matches) != 1:
        raise ValueError(f"Expected exactly one {label}, found {len(matches)}")
    return matches[0]

def merge_client(live, canonical, edge):
    leaves = [one(edge.get("outbounds", []), lambda x, tag=tag: x.get("tag") == tag, tag) for tag in LEAF_TAGS]
    identities = {x.get("uuid") for x in leaves}
    if len(identities) != 1 or not all(x.get("type") == "vless" for x in leaves):
        raise ValueError("The three authenticated VLESS leaves must share one identity")
    identity = next(iter(identities))
    uuid.UUID(identity)
    result = copy.deepcopy(live)
    changes = []
    for tag in TAGS:
        current = one(result.get("inbounds", []), lambda x: x.get("tag") == tag, tag)
        generated = one(canonical.get("inbounds", []), lambda x: x.get("tag") == tag, tag)
        if current.get("protocol") != "vless" or generated.get("protocol") != "vless":
            raise ValueError(f"Unexpected protocol for {tag}")
        desired = one(generated.get("settings", {}).get("clients", []), lambda x: x.get("id") == identity, f"{tag} canonical client")
        if desired.get("flow") != "xtls-rprx-vision" or not desired.get("email"):
            raise ValueError(f"Incomplete canonical client for {tag}")
        existing = current.get("settings", {}).get("clients")
        if not isinstance(existing, list):
            raise ValueError(f"Missing clients array for {tag}")
        matches = [x for x in existing if x.get("id") == identity]
        if matches:
            if len(matches) != 1 or matches[0] != desired:
                raise ValueError(f"Existing client differs from canonical assignment for {tag}")
        else:
            if any(x.get("email") == desired["email"] for x in existing):
                raise ValueError(f"Existing email collision for {tag}")
            existing.append(copy.deepcopy(desired))
            changes.append(tag)
    return result, changes

def run(argv, timeout=20, env=None):
    p = subprocess.run(argv, text=True, capture_output=True, timeout=timeout, env=env)
    if p.returncode:
        # Private config or command diagnostics must not be copied to public logs.
        raise RuntimeError(f"{Path(argv[0]).name} failed with exit {p.returncode}")
    return p.stdout.strip()

def validate(path):
    env = dict(os.environ)
    env["XRAY_LOCATION_ASSET"] = "/etc/vpn-panel/xray-geo"
    run(["/usr/local/bin/xray", "run", "-test", "-config", str(path)], env=env)

def atomic_write(path, data, metadata):
    fd, temporary = tempfile.mkstemp(prefix=path.name + ".router-autoheal.", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.chown(temporary, metadata.st_uid, metadata.st_gid)
        os.chmod(temporary, stat.S_IMODE(metadata.st_mode))
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)

def service_ready():
    for _ in range(20):
        p = subprocess.run(["systemctl", "is-active", "--quiet", UNIT], timeout=3)
        if p.returncode == 0:
            pid = run(["systemctl", "show", UNIT, "-p", "MainPID", "--value"])
            if int(pid or "0") > 0:
                try:
                    for port in (23444, 23446, 23448):
                        with socket.create_connection(("127.0.0.1", port), timeout=0.25):
                            pass
                    return int(pid)
                except OSError:
                    pass
        time.sleep(0.25)
    raise RuntimeError("Regional relay service did not become active")

def restore(backup, manifest, expected_sha):
    current = LIVE.read_bytes()
    if digest(current) != expected_sha:
        raise RuntimeError("Rollback CAS failed: live config has changed")
    data = (backup / "config.before.json").read_bytes()
    if digest(data) != manifest["before_sha256"]:
        raise RuntimeError("Backup digest mismatch")
    validate(backup / "config.before.json")
    metadata = (backup / "config.before.json").stat()
    atomic_write(LIVE, data, metadata)
    run(["systemctl", "restart", UNIT])
    return service_ready()

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--canonical", type=Path)
    parser.add_argument("--edge-candidate", type=Path)
    parser.add_argument("--expected-live-sha256")
    parser.add_argument("--apply", action="store_true")
    parser.add_argument("--rollback", type=Path)
    args = parser.parse_args()
    if os.geteuid() != 0:
        parser.error("Run with sudo to read the protected runtime and preserve ownership")
    if args.rollback:
        backup = args.rollback.resolve()
        if backup.parent != BACKUP_ROOT:
            parser.error("Rollback must name a direct child of the controlled backup root")
        manifest = json.loads((backup / "manifest.json").read_text())
        if digest(LIVE.read_bytes()) == manifest["before_sha256"]:
            print(json.dumps({"status": "already_rolled_back", "backup": str(backup)}))
            return
        pid = restore(backup, manifest, manifest["after_sha256"])
        print(json.dumps({"status": "rolled_back", "pid": pid, "backup": str(backup)}))
        return
    if not args.canonical or not args.edge_candidate or not args.expected_live_sha256:
        parser.error("--canonical, --edge-candidate and --expected-live-sha256 are required")
    before = LIVE.read_bytes()
    before_sha = digest(before)
    if before_sha != args.expected_live_sha256:
        raise RuntimeError("Preflight CAS failed: live config has changed")
    candidate, changes = merge_client(
        json.loads(before),
        json.loads(args.canonical.read_bytes()),
        json.loads(args.edge_candidate.read_bytes()),
    )
    if not changes:
        print(json.dumps({"status": "unchanged", "before_sha256": before_sha, "changed_inbounds": []}))
        return
    after = (json.dumps(candidate, ensure_ascii=False, indent=2) + "\n").encode()
    after_sha = digest(after)
    staging_root = args.canonical.resolve().parent
    fd, staging_name = tempfile.mkstemp(prefix="controller-client.", suffix=".json", dir=staging_root)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(after)
        os.chmod(staging_name, 0o600)
        validate(Path(staging_name))
        receipt = {"status": "validated", "before_sha256": before_sha, "after_sha256": after_sha, "changed_inbounds": changes}
        if not args.apply:
            print(json.dumps(receipt))
            return
        if digest(LIVE.read_bytes()) != before_sha:
            raise RuntimeError("Install CAS failed: live config has changed")
        stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")
        backup = BACKUP_ROOT / stamp
        backup.mkdir(parents=True, mode=0o700)
        os.chmod(BACKUP_ROOT, 0o700)
        metadata = LIVE.stat()
        shutil.copy2(LIVE, backup / "config.before.json")
        os.chown(backup / "config.before.json", metadata.st_uid, metadata.st_gid)
        manifest = {**receipt, "at": stamp, "unit": UNIT, "live": str(LIVE)}
        (backup / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
        os.chmod(backup / "manifest.json", 0o600)
        if digest(LIVE.read_bytes()) != before_sha:
            raise RuntimeError("Final install CAS failed")
        atomic_write(LIVE, after, metadata)
        try:
            run(["systemctl", "restart", UNIT])
            pid = service_ready()
        except Exception:
            restore(backup, manifest, after_sha)
            raise RuntimeError(f"Install failed and was rolled back; backup {backup}")
        receipt.update(status="applied", pid=pid, backup=str(backup))
        print(json.dumps(receipt))
    finally:
        Path(staging_name).unlink(missing_ok=True)

if __name__ == "__main__":
    main()
