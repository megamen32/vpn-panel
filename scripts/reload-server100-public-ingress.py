#!/usr/bin/env python3
"""CAS-protected graceful reload of the existing server-100 HAProxy.

The only admitted config change is the dedicated router PROXY lane generated
from the actual Nginx :443 SNI map (or its exact removal for rollback).
The raw :443 and existing :14445 listeners are not changed.
"""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
import time

LIVE = Path("/etc/haproxy/haproxy.cfg")
STREAM = Path("/etc/nginx/stream.d/server100-direct443.conf")
LANE = "10.77.0.11:18443"
LOCK = Path("/run/lock/server100-public-ingress-reload.lock")
RECEIPTS = Path("/var/lib/server100-public-ingress-reload")
BEGIN = "# BEGIN MANAGED: router original-client-IP lane\n"
END = "# END MANAGED: router original-client-IP lane\n"
SPECIAL = "10.77.0.11:14445"
DEFAULT = "127.0.0.1:8444"
DMO = "127.0.0.1:18449"
DNS_REGEX = r"^[a-z0-9-]+\.dns\.example\.com$"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def read_regular(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as f:
        require(stat.S_ISREG(os.fstat(f.fileno()).st_mode), "not a regular file")
        data = f.read(2 * 1024 * 1024 + 1)
    require(len(data) <= 2 * 1024 * 1024, "configuration too large")
    return data


def render_lane(stream):
    text = stream.decode()
    matches = re.findall(r"(?m)^map \$ssl_preread_server_name \$s100_direct443_upstream \{\n(.*?)^\}", text, re.S | re.M)
    require(len(matches) == 1, "unexpected Nginx SNI map")
    require(re.search(r"(?m)^\s*listen 10\.77\.0\.11:443;\s*$", text)
            and re.search(r"(?m)^\s*proxy_pass \$s100_direct443_upstream;\s*$", text)
            and re.search(r"(?m)^\s*proxy_protocol on;\s*$", text)
            and re.search(r"(?m)^\s*proxy_timeout 720s;\s*$", text)
            and re.search(r"(?m)^\s*proxy_connect_timeout 5s;\s*$", text),
            "Nginx stream contract changed")
    rows = {}
    for raw in matches[0].splitlines():
        line = raw.partition("#")[0].strip()
        if not line:
            continue
        m = re.fullmatch(r"(\S+)\s+(\S+);", line)
        require(m is not None, "unsupported Nginx map expression")
        name, dest = m.groups()
        require(name not in rows, "duplicate Nginx SNI")
        require(dest in (DEFAULT, SPECIAL, DMO), "unreviewed Nginx upstream")
        rows[name] = dest
    require(rows.pop("default", None) == DEFAULT, "Nginx default changed")
    require(rows.pop("~*" + DNS_REGEX, None) == SPECIAL, "DNS regex changed")
    require(all(re.fullmatch(r"[a-z0-9][a-z0-9.-]*", n) for n in rows), "unsupported SNI name")
    require(rows.get("dmo.example.com") == DMO, "DMO TLS lane changed")
    require(all(d == SPECIAL or (n == "dmo.example.com" and d == DMO)
                for n, d in rows.items()), "unreviewed exact SNI route")
    special = sorted(n for n, d in rows.items() if d == SPECIAL)
    require(bool(special), "no special SNI routes")
    return ("\n" + BEGIN +
        "frontend router_original_client_tls\n"
        "    mode tcp\n"
        f"    bind {LANE}\n"
        "    tcp-request connection reject unless { src 10.77.0.10 }\n"
        "    tcp-request connection expect-proxy layer4\n"
        "    timeout client 720s\n"
        "    tcp-request inspect-delay 30s\n"
        "    tcp-request content accept if { req.ssl_hello_type 1 }\n"
        "    acl router_special_sni req.ssl_sni -i " + " ".join(special) + "\n"
        "    acl router_special_dns req.ssl_sni -m reg -i '" + DNS_REGEX + "'\n"
        "    acl router_dmo_sni req.ssl_sni -i dmo.example.com\n"
        "    use_backend router_original_dmo if router_dmo_sni\n"
        "    use_backend router_original_special if router_special_sni or router_special_dns\n"
        "    default_backend router_original_default\n"
        "\nbackend router_original_default\n"
        "    mode tcp\n    timeout connect 5s\n    timeout server 720s\n"
        f"    server origin {DEFAULT} send-proxy-v2\n"
        "\nbackend router_original_special\n"
        "    mode tcp\n    timeout connect 5s\n    timeout server 720s\n"
        f"    server origin {SPECIAL} send-proxy-v2\n"
        "\nbackend router_original_dmo\n"
        "    mode tcp\n    timeout connect 5s\n    timeout server 720s\n"
        f"    server origin {DMO} send-proxy-v2\n" + END).encode()


def candidate_for(before, stream):
    require(BEGIN.encode() not in before and END.encode() not in before, "lane already present")
    require(not re.search(rb"(?m)^\s*bind\s+\S*:18443\b", before), "private port already configured")
    return before + render_lane(stream)


def check_transition(before, after, stream, rollback=False):
    if rollback:
        require(candidate_for(after, stream) == before, "not an exact owned lane rollback")
    else:
        require(candidate_for(before, stream) == after, "candidate changes existing listeners or routes")


def run(argv, timeout=15):
    p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    if p.returncode:
        # Never echo full config or auth material from validator output.
        raise RuntimeError(f"{argv[0]} failed: exit {p.returncode}")
    return p.stdout


def proc_identity(pid):
    try:
        # comm can contain spaces/parentheses; starttime is field 22.
        info = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
        return int(pid), int(info[19])
    except (FileNotFoundError, ProcessLookupError, IndexError, ValueError):
        return None


def listeners():
    result = {}
    for line in run(["ss", "-H", "-ltnp"]).splitlines():
        columns = line.split()
        if len(columns) >= 5:
            result.setdefault(columns[3], set()).update(int(p) for p in re.findall(r"pid=(\d+)", line))
    return result


class Runtime:
    def master(self):
        require(run(["systemctl", "is-active", "haproxy.service"]).strip() == "active",
                "existing HAProxy service is not active")
        pid = int(run(["systemctl", "show", "-p", "MainPID", "--value", "haproxy.service"]).strip())
        ident = proc_identity(pid)
        require(pid > 1 and ident is not None, "HAProxy master unavailable")
        argv = Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0")
        require(b"-Ws" in argv and argv.count(b"-f") == 1
                and argv[argv.index(b"-f")+1] == os.fsencode(LIVE),
                "unexpected HAProxy master/config identity")
        require(Path(f"/proc/{pid}/exe").resolve() == Path("/usr/sbin/haproxy").resolve(),
                "unexpected HAProxy binary")
        return ident

    def workers(self, master):
        require(self.master() == master, "HAProxy master changed")
        children = Path(f"/proc/{master[0]}/task/{master[0]}/children").read_text().split()
        return {ident for p in children if (ident := proc_identity(p))
                and Path(f"/proc/{p}/comm").read_text().strip() == "haproxy"}

    def preflight(self, master, rollback):
        workers = self.workers(master)
        require(bool(workers), "no existing HAProxy worker")
        sockets = listeners()
        pids = {p for p, _ in workers}
        existing = {addr for addr, owners in sockets.items() if owners & pids}
        require(SPECIAL in existing, "existing HAProxy TLS listener not serving")
        require((LANE in existing) == rollback, "private lane is not in expected state")
        self.check_nginx(sockets)
        return workers, existing

    def check_nginx(self, sockets):
        for addr in ("10.77.0.11:443", DMO):
            require(any(Path(f"/proc/{p}/comm").read_text().strip() == "nginx"
                        for p in sockets.get(addr, set()) if Path(f"/proc/{p}/comm").exists()),
                    f"Nginx listener missing: {addr}")
        require(any(Path(f"/proc/{p}/comm").read_text().strip() == "nginx"
                    for addr in (DEFAULT, "0.0.0.0:8444", "*:8444")
                    for p in sockets.get(addr, set()) if Path(f"/proc/{p}/comm").exists()),
                "Nginx shared TLS listener missing")

    def validate(self, path):
        run(["/usr/sbin/haproxy", "-c", "-q", "-f", str(path)])

    def rollback_ready(self):
        require(not run(["systemctl", "show", "-p", "Job", "--value", "haproxy.service"]).strip(), "systemd reload job still pending")

    def reload(self):
        # systemd's existing ExecReload validates then signals the same master.
        run(["systemctl", "reload", "haproxy.service"])

    def wait(self, master, old, required, absent):
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            new = self.workers(master) - old
            sockets = listeners()
            pids = {p for p, _ in new}
            if pids and all(sockets.get(addr, set()) & pids for addr in required) and not any(
                    sockets.get(addr, set()) & pids for addr in absent):
                self.check_nginx(sockets)
                return sorted(new)
            time.sleep(.2)
        raise RuntimeError("new worker did not acquire the required listeners")


def sync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def atomic_write(path, data, metadata=None):
    fd, name = tempfile.mkstemp(prefix="." + path.name + ".", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as f:
            if metadata is not None:
                os.fchown(f.fileno(), metadata.st_uid, metadata.st_gid)
                os.fchmod(f.fileno(), stat.S_IMODE(metadata.st_mode))
            else:
                os.fchmod(f.fileno(), 0o600)
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(name, path)
        sync_dir(path.parent)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def write_backup(path, data):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    sync_dir(path.parent)


def transact(live, stream_path, candidate, before_sha, after_sha, runtime, directory, apply=False, rollback=False):
    before = read_regular(live)
    stream = read_regular(stream_path)
    require(digest(before) == before_sha, "live configuration changed (CAS)")
    require(digest(candidate) == after_sha and after_sha != before_sha, "candidate digest mismatch")
    check_transition(before, candidate, stream, rollback)
    master = runtime.master()
    workers, existing = runtime.preflight(master, rollback)
    expected = (existing - {LANE}) if rollback else (existing | {LANE})
    absent = {LANE} if rollback else set()
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    require(stat.S_IMODE(directory.stat().st_mode) == 0o700, "receipt directory must be private")
    tx = Path(tempfile.mkdtemp(prefix="reload-", dir=directory))
    state = {"phase": "prepared", "before_sha256": before_sha, "after_sha256": after_sha,
             "master": master, "old_workers": sorted(workers), "nginx_map_sha256": digest(stream),
             "existing_listeners": sorted(existing), "expected_listeners": sorted(expected)}
    def record(phase, **data):
        state.update(phase=phase, **data)
        atomic_write(tx / "receipt.json", (json.dumps(state, indent=2) + "\n").encode())
    record("prepared")
    staged = tx / "candidate.cfg"
    write_backup(staged, candidate)
    runtime.validate(staged)
    require(read_regular(live) == before and read_regular(stream_path) == stream
            and runtime.master() == master, "preflight changed")
    if not apply:
        record("validated")
        return state | {"receipt": str(tx / "receipt.json")}
    meta = live.stat(follow_symlinks=False)
    require(stat.S_ISREG(meta.st_mode) and meta.st_uid == os.geteuid(), "unexpected live configuration owner")
    write_backup(tx / "before.cfg", before)
    # Revalidate under the same controller lock immediately before the swap.
    require(read_regular(live) == before and read_regular(stream_path) == stream
            and runtime.master() == master, "live state changed before activation")
    record("swapping")
    try:
        atomic_write(live, candidate, meta)
        record("reloading")
        runtime.reload()
        new = runtime.wait(master, workers, expected, absent)
        require(read_regular(live) == candidate and read_regular(stream_path) == stream
                and runtime.master() == master, "activation changed concurrently")
        record("accepted", new_workers=new)
    except Exception as exc:
        # A foreign revision or an unknown/replaced master is never overwritten.
        try:
            require(read_regular(live) == candidate and runtime.master() == master,
                    "cannot prove ownership for rollback")
            require(not isinstance(exc, subprocess.TimeoutExpired), "reload outcome unknown")
            runtime.rollback_ready()
            rollback_workers = runtime.workers(master)
            record("rolling_back", error=str(exc))
            atomic_write(live, before, meta)
            runtime.reload()
            restored = runtime.wait(master, rollback_workers, existing, {LANE} - existing)
            require(read_regular(live) == before and runtime.master() == master, "rollback changed")
            record("rolled_back", restored_workers=restored)
        except Exception as rollback_exc:
            record("reconcile_required", error=str(exc), rollback_error=str(rollback_exc))
        raise RuntimeError(f"{state['phase']}: {tx / 'receipt.json'}") from exc
    return state | {"receipt": str(tx / "receipt.json")}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("stage", "check", "apply", "rollback"))
    parser.add_argument("candidate", type=Path)
    parser.add_argument("before", nargs="?")
    parser.add_argument("after", nargs="?")
    args = parser.parse_args()
    require(os.geteuid() == 0, "run through the authorized sudo controller")
    fd = os.open(LOCK, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "rb+") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if args.action == "stage":
            require(args.before is None and args.after is None, "stage takes only a new output file")
            before = read_regular(LIVE)
            result = candidate_for(before, read_regular(STREAM))
            write_backup(args.candidate, result)
            print(json.dumps({"candidate": str(args.candidate), "before_sha256": digest(before),
                              "after_sha256": digest(result)}, indent=2))
        else:
            require(bool(re.fullmatch(r"[0-9a-f]{64}", args.before or "")) and
                    bool(re.fullmatch(r"[0-9a-f]{64}", args.after or "")), "exact digests required")
            print(json.dumps(transact(LIVE, STREAM, read_regular(args.candidate), args.before, args.after,
                                     Runtime(), RECEIPTS, args.action != "check", args.action == "rollback"), indent=2))


if __name__ == "__main__":
    main()
