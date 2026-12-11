#!/usr/bin/env python3
"""Install one VUSA CDN vhost and SNI entry without replacing other routes."""
import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
import time

HOST = "vusa-cdn.example.net"


def paths(root=Path("/")):
    return {
        "stream": root / "etc/nginx/stream-smart-edge.conf",
        "vhost": root / "etc/nginx/sites-available/vusa-cdn",
        "link": root / "etc/nginx/sites-enabled/vusa-cdn",
        "backups": root / "var/backups/vpn-panel/vusa-cdn",
    }


def fingerprint(path):
    if path.is_symlink():
        return "symlink:" + os.readlink(path)
    if not path.exists():
        return "absent"
    if not path.is_file():
        raise RuntimeError("Refusing a non-file target")
    return hashlib.sha256(path.read_bytes()).hexdigest()


def view(p):
    return {key: fingerprint(p[key]) for key in ("stream", "vhost", "link")}


def add_sni(body):
    existing = re.findall(r"(?m)^\s*" + re.escape(HOST) + r"\s+([^;]+);[^\n]*$", body)
    if existing:
        if existing == ["own_https_backend"]:
            return body
        raise RuntimeError("CDN hostname already has a conflicting or duplicate SNI route")
    pattern = r"(?m)^([ \t]*)vusa\.example\.com[ \t]+own_https_backend;[ \t]*$"
    hits = list(re.finditer(pattern, body))
    if len(hits) != 1:
        raise RuntimeError("Expected one canonical VUSA own_https_backend route")
    match = hits[0]
    return body[:match.end()] + "\n" + match.group(1) + HOST + " own_https_backend;" + body[match.end():]


def snapshot(path):
    if path.is_symlink():
        return {"kind": "link", "target": os.readlink(path)}
    if not path.exists():
        return {"kind": "absent"}
    info = path.stat()
    return {"kind": "file", "text": path.read_text(), "mode": stat.S_IMODE(info.st_mode),
            "uid": info.st_uid, "gid": info.st_gid}


def atomic_text(path, body, prior=None):
    prior = prior or {"mode": 0o644, "uid": os.geteuid(), "gid": os.getegid()}
    fd, temporary = tempfile.mkstemp(prefix=".vusa-cdn-", dir=path.parent)
    try:
        with os.fdopen(fd, "w") as stream:
            stream.write(body)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temporary, prior["mode"])
        os.chown(temporary, prior["uid"], prior["gid"])
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def save_receipt(backup, state):
    (backup / "state.json").write_text(json.dumps(state, indent=2) + "\n")
    (backup / "state.json").chmod(0o600)


def restore(p, backup, state, validate, reload_nginx):
    if view(p) != state["after"]:
        raise RuntimeError("Rollback CAS mismatch: later changes preserved")
    for key in ("stream", "vhost", "link"):
        target, old = p[key], state["before"][key]
        if old["kind"] == "file":
            atomic_text(target, old["text"], old)
        elif old["kind"] == "link":
            if fingerprint(target) != "symlink:" + old["target"]:
                target.unlink(missing_ok=True)
                target.symlink_to(old["target"])
        else:
            target.unlink(missing_ok=True)
    validate()
    reload_nginx()
    state["status"] = "rolled_back"
    state["rollback_utc"] = datetime.datetime.now(datetime.timezone.utc).isoformat()
    save_receipt(backup, state)


def apply(p, expected, vhost, validate, reload_nginx, probe):
    if view(p) != expected:
        raise RuntimeError("Apply CAS mismatch: no files changed")
    if expected["stream"] == "absent" or p["stream"].is_symlink():
        raise RuntimeError("Expected a regular existing stream map")
    if expected["link"] not in ("absent", "symlink:" + str(p["vhost"])):
        raise RuntimeError("Refusing to replace another enabled vhost")
    if p["vhost"].is_symlink():
        raise RuntimeError("Refusing a symlink for the managed vhost")
    new_stream = add_sni(p["stream"].read_text())
    before = {key: snapshot(p[key]) for key in ("stream", "vhost", "link")}
    p["backups"].mkdir(parents=True, exist_ok=True, mode=0o700)
    backup = Path(tempfile.mkdtemp(prefix=datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ-"), dir=p["backups"]))
    backup.chmod(0o700)
    state = {"status": "prepared", "host": HOST, "before": before, "after": dict(expected)}
    save_receipt(backup, state)
    if view(p) != expected:
        raise RuntimeError("Apply CAS mismatch before activation")
    try:
        atomic_text(p["vhost"], vhost, before["vhost"] if before["vhost"]["kind"] == "file" else None)
        state["after"]["vhost"] = hashlib.sha256(vhost.encode()).hexdigest()
        if expected["link"] == "absent":
            p["link"].symlink_to(p["vhost"])
        state["after"]["link"] = "symlink:" + str(p["vhost"])
        atomic_text(p["stream"], new_stream, before["stream"])
        state["after"]["stream"] = hashlib.sha256(new_stream.encode()).hexdigest()
        save_receipt(backup, state)
        validate()
        reload_nginx()
        probe()
        state["status"] = "applied"
        state["applied_utc"] = datetime.datetime.now(datetime.timezone.utc).isoformat()
        save_receipt(backup, state)
        return {"ok": True, "backup": str(backup), "after": state["after"]}
    except Exception:
        restore(p, backup, state, validate, reload_nginx)
        raise


def run_checked(argv):
    result = subprocess.run(argv, capture_output=True, timeout=12)
    if result.returncode:
        raise RuntimeError(argv[0] + " failed with rc " + str(result.returncode))
    return result.stdout


def wait_origin_ready(probe, budget=10.0, clock=time.monotonic, pause=time.sleep):
    """Allow old workers to drain, but preserve a hard readiness deadline."""
    deadline = clock() + budget
    last_error = None
    while deadline > clock():
        try:
            probe(min(2.0, deadline - clock()))
            return
        except (RuntimeError, subprocess.TimeoutExpired) as error:
            last_error = error
        pause(min(0.25, max(0.0, deadline - clock())))
    raise RuntimeError("Origin TLS/SNI health did not become ready before deadline") from last_error


def remote_main(payload):
    if run_checked(["hostname"]).decode().strip() != "vusa.example.com":
        raise RuntimeError("Refusing a non-VUSA host")
    p = paths()
    def validate():
        run_checked(["nginx", "-t"])
    def reload_nginx():
        run_checked(["systemctl", "reload", "nginx"])
    if payload["action"] == "inspect":
        print(json.dumps({"host": HOST, "current": view(p)}))
    elif payload["action"] == "apply":
        run_checked(["openssl", "x509", "-in", "/etc/letsencrypt/live/" + HOST + "/fullchain.pem", "-noout", "-checkhost", HOST])
        def probe(attempt_timeout):
            result = subprocess.run(
                ["curl", "--noproxy", "*", "--silent", "--show-error",
                 "--max-time", str(attempt_timeout), "--resolve", HOST + ":443:127.0.0.1",
                 "--write-out", "\n%{http_code}", "https://" + HOST + "/healthz"],
                capture_output=True, timeout=attempt_timeout + 0.25)
            body, _, status = result.stdout.rpartition(b"\n")
            if result.returncode or status != b"200" or body != b"vusa cdn gateway\n":
                raise RuntimeError("Origin TLS/SNI health mismatch: curl=" + str(result.returncode)
                                   + " http=" + status.decode("ascii", errors="replace"))
        print(json.dumps(apply(p, payload["expected"], payload["vhost"], validate, reload_nginx,
                               lambda: wait_origin_ready(probe))))
    elif payload["action"] == "rollback":
        backup = Path(payload["backup"]).resolve()
        if backup.parent != p["backups"].resolve():
            raise RuntimeError("Backup outside the owned directory")
        state = json.loads((backup / "state.json").read_text())
        restore(p, backup, state, validate, reload_nginx)
        print(json.dumps({"ok": True, "status": "rolled_back", "backup": str(backup)}))
    else:
        raise RuntimeError("Unknown action")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["inspect", "apply", "rollback"])
    parser.add_argument("--target", default="vusa")
    parser.add_argument("--jump")
    parser.add_argument("--expected", help="JSON object returned as current by inspect")
    parser.add_argument("--backup")
    args = parser.parse_args()
    payload = {"action": args.action}
    if args.action == "apply":
        if not args.expected:
            parser.error("--expected is required for apply")
        payload["expected"] = json.loads(args.expected)
        payload["vhost"] = (Path(__file__).resolve().parents[1] / "deploy/vusa/nginx/cdn-https.conf").read_text()
    if args.action == "rollback":
        if not args.backup:
            parser.error("--backup is required for rollback")
        payload["backup"] = args.backup
    command = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=12"]
    if args.jump:
        command += ["-J", args.jump]
    command += [args.target, "python3", "-"]
    source = "__name__ = 'vusa_cdn_remote'\n" + Path(__file__).read_text() + "\nremote_main(" + repr(payload) + ")\n"
    result = subprocess.run(command, input=source, text=True, timeout=80)
    raise SystemExit(result.returncode)


if __name__ == "__main__":
    main()
