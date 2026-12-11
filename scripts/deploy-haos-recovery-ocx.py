#!/usr/bin/env python3
"""Persist an already healthy OCX runtime failover without rebuilding HAOS.

Only the single OCX backend server line may change. The existing recovery
configuration lock, runtime checks, validation, CAS, and rollback are required.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import socket
import stat
import subprocess
import sys
import urllib.error
import urllib.request

HOST = "ocx.example.com"
CONFIG = Path("/data/haproxy.cfg")
LOCK = Path("/data/.herder-mesh-config-lock")
SOCKET = "/tmp/public-entry.sock"
OLD = "10.77.0.41:10100"
NEW = "10.77.0.40:10100"


def patch_config(text, endpoint):
    if endpoint != NEW:
        raise ValueError("unexpected OCX target")
    matches = list(re.finditer(r"(?m)^backend be_ocx_http[ \t]*\n", text))
    if len(matches) != 1:
        raise ValueError("exactly one OCX backend is required")
    start = matches[0].end()
    following = re.search(r"(?m)^[^ \t\n#]", text[start:])
    end = start + following.start() if following else len(text)
    block = text[start:end]
    rows = list(re.finditer(r"(?m)^([ \t]+server[ \t]+)(ocx88|ocx_hub)([ \t]+)([^ \t\n]+)(?=[ \t\n]|$)", block))
    all_rows = re.findall(r"(?m)^[ \t]+server[ \t]+", block)
    if len(rows) != 1 or len(all_rows) != 1:
        raise ValueError("unexpected OCX backend roster")
    row = rows[0]
    if row.group(4) not in (OLD, NEW):
        raise ValueError("foreign OCX backend target; refusing")
    replacement = row.group(1) + "ocx_hub" + row.group(3) + endpoint
    return text[:start] + block[:row.start()] + replacement + block[row.end():] + text[end:]


def runtime():
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(4)
        s.connect(SOCKET)
        s.sendall(b"show servers state be_ocx_http\n")
        s.shutdown(socket.SHUT_WR)
        chunks = []
        while True:
            part = s.recv(4096)
            if not part:
                break
            chunks.append(part)
        rows = [r.split() for r in b"".join(chunks).decode().splitlines()
                if len(r.split()) > 18 and r.split()[1] == "be_ocx_http"]
    if len(rows) != 1:
        raise RuntimeError("unexpected runtime backend roster")
    r = rows[0]
    if r[3] not in ("ocx88", "ocx_hub") or r[4] != "10.77.0.40" or r[18] != "10100" or r[5] != "2" or r[6] != "0":
        raise RuntimeError("runtime OCX route is not healthy on the new target")
    return {"server": r[3], "address": r[4], "port": int(r[18]), "state": "UP"}


def probe():
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    for path, want in (("/readyz", 200), ("/v1/models", 401)):
        req = urllib.request.Request("http://" + NEW + path, headers={"Host": HOST})
        try:
            with opener.open(req, timeout=5) as r:
                code = r.status
        except urllib.error.HTTPError as e:
            code = e.code
        if code != want:
            raise RuntimeError("OCX probe failed: " + path + " HTTP " + str(code))


def limits():
    resource.setrlimit(resource.RLIMIT_AS, (128 * 1024**2, 128 * 1024**2))
    resource.setrlimit(resource.RLIMIT_CPU, (10, 10))


def write_new(path, data, mode, owner):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    with os.fdopen(fd, "wb") as f:
        os.fchown(f.fileno(), *owner)
        os.fchmod(f.fileno(), mode)
        f.write(data)
        f.flush()
        os.fsync(f.fileno())


def digest(data):
    return hashlib.sha256(data).hexdigest()


def remote(mode, endpoint):
    if mode not in ("--dry-run", "--apply") or endpoint != NEW:
        raise ValueError("invalid scope")
    probe()
    before_runtime = runtime()
    available = int(next(l.split()[1] for l in Path("/proc/meminfo").read_text().splitlines() if l.startswith("MemAvailable:"))) * 1024
    if available < 640 * 1024**2:
        raise RuntimeError("insufficient recovery validation headroom")
    LOCK.mkdir(mode=0o700)
    stage = LOCK / "ocx-candidate.cfg"
    rollback_stage = LOCK / "ocx-restore.cfg"
    swapped = False
    old = candidate = None
    metadata = None
    try:
        if CONFIG.is_symlink() or not CONFIG.is_file():
            raise RuntimeError("unexpected config path type")
        old = CONFIG.read_bytes()
        candidate = patch_config(old.decode(), endpoint).encode()
        info = CONFIG.stat()
        metadata = (stat.S_IMODE(info.st_mode), (info.st_uid, info.st_gid))
        write_new(stage, candidate, *metadata)
        result = subprocess.run(["haproxy", "-c", "-f", str(stage), "-f", "/data/router-users.cfg"],
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                timeout=12, preexec_fn=limits)
        if result.returncode:
            raise RuntimeError("HAProxy validation failed")
        if CONFIG.read_bytes() != old:
            raise RuntimeError("foreign config change during validation")
        runtime()
        probe()
        if mode == "--apply" and old != candidate:
            backup = CONFIG.with_name("haproxy-ocx-before-" + digest(old)[:16] + ".cfg")
            if backup.exists():
                if backup.read_bytes() != old:
                    raise RuntimeError("rollback receipt mismatch")
            else:
                write_new(backup, old, 0o600, metadata[1])
            if CONFIG.read_bytes() != old:
                raise RuntimeError("foreign config change before install")
            os.replace(stage, CONFIG)
            swapped = True
            if CONFIG.read_bytes() != candidate:
                raise RuntimeError("installed config readback mismatch")
            probe()
            runtime()
        print(json.dumps({"status": "installed" if swapped else ("validated" if mode == "--dry-run" else "already_current"),
                          "before_sha": digest(old), "candidate_sha": digest(candidate),
                          "runtime": before_runtime, "reloaded": False, "image_rebuilt": False}))
    except BaseException:
        if swapped and CONFIG.read_bytes() == candidate:
            write_new(rollback_stage, old, *metadata)
            os.replace(rollback_stage, CONFIG)
        raise
    finally:
        stage.unlink(missing_ok=True)
        rollback_stage.unlink(missing_ok=True)
        LOCK.rmdir()


def self_test():
    sample = ("backend be_other\n    server old 10.77.0.41:10100 check\n\n"
              "backend be_ocx_http\n    option httpchk\n    server ocx88 " + OLD + " check inter 2s\n\n"
              "backend be_next\n    server old " + OLD + " check\n")
    expected = sample.replace("server ocx88 " + OLD, "server ocx_hub " + NEW)
    assert patch_config(sample, NEW) == expected
    assert patch_config(expected, NEW) == expected
    for bad in (sample.replace("be_ocx_http", "be_missing"),
                sample.replace("server ocx88 " + OLD, "server foreign 192.168.2.6:10100"),
                sample.replace("    option httpchk", "    server second 10.77.0.40:10100 check")):
        try:
            patch_config(bad, NEW)
        except ValueError:
            pass
        else:
            raise AssertionError("foreign config accepted")
    print("OCX scoped config tests passed")


def main():
    if len(sys.argv) == 2 and sys.argv[1] == "--self-test":
        self_test()
        return
    if len(sys.argv) == 4 and sys.argv[1] == "--remote":
        remote(sys.argv[2], sys.argv[3])
        return
    if len(sys.argv) != 2 or sys.argv[1] not in ("--dry-run", "--apply"):
        raise SystemExit("use --dry-run or --apply")
    root = Path(__file__).resolve().parent.parent
    topology = json.loads((root / "deploy/public-ingress/topology.json").read_text())
    routes = [r for r in topology["recoveryDirectRoutes"] if r["id"] == "ocx"]
    if len(routes) != 1:
        raise SystemExit("unexpected topology")
    route = routes[0]
    if route["hostnames"] != [HOST] or route["targetNode"] != "server-44" or route["port"] != 10100 or route["health"]["path"] != "/readyz":
        raise SystemExit("unexpected OCX topology")
    address = topology["ingressServicePlacement"]["nodes"][route["targetNode"]]["lanAddress"]
    endpoint = address + ":" + str(route["port"])
    if endpoint != NEW:
        raise SystemExit("unexpected target address")
    haos = topology["haos"]
    if haos["sshHost"] != "root@10.77.0.12" or int(haos["sshPort"]) != 2228 or haos["container"] != "app_local_bezrabotnyi_recovery_haproxy":
        raise SystemExit("unexpected recovery target")
    subprocess.run(["ssh", "-p", str(haos["sshPort"]), "-o", "BatchMode=yes",
                    "-o", "StrictHostKeyChecking=yes", "-o", "ConnectTimeout=5",
                    haos["sshHost"], "docker", "exec", "-i", haos["container"],
                    "python3", "-", "--remote", sys.argv[1], endpoint],
                   input=Path(__file__).read_bytes(), check=True, timeout=40)


if __name__ == "__main__":
    main()
