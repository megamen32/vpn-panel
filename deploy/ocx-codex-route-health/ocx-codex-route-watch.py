#!/usr/bin/env python3
"""Feed confirmed native Codex stalls back to Smart Edge. Run as the OCX user on 88."""

import concurrent.futures
import json
import os
from pathlib import Path
import re
import selectors
import shlex
import subprocess
import time

USAGE = Path.home() / ".opencodex/usage.jsonl"
STATE = Path(os.environ.get("XDG_STATE_HOME") or Path.home() / ".local/state") / "ocx-codex-route-health"
ADDON = "app_00000000_bezrabotnyi_transparent_smart_edge"
SSH = ["/usr/bin/ssh", "-T", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
       "-o", "ConnectTimeout=4", "-o", "ClearAllForwardings=yes"]
SELECTOR = "http://127.0.0.1:9095/proxies/"
READ_EFFECTIVE_ROUTE = """
set -eu
route() { curl -q -fsS --max-time 3 "$1" | jq -er '.now | select(type == "string" and length > 0)'; }
tag=$(route '""" + SELECTOR + """openai-codex-route')
if [ "$tag" = openai-us-route ]; then route '""" + SELECTOR + """openai-us-route'; else printf '%s\\n' "$tag"; fi
"""
MAX_RECORD = 1024 * 1024
POLL_SECONDS = 60
PASSIVE_GRACE = 35


def haos_command(*args):
    return SSH + ["haos", shlex.join(["docker", "exec", ADDON, *args])]


def effective_route():
    try:
        result = subprocess.run(haos_command("sh", "-c", READ_EFFECTIVE_ROUTE),
                                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, timeout=12, check=True)
    except (OSError, subprocess.SubprocessError):
        return None
    tag = result.stdout.strip()
    if not re.fullmatch(rb"[A-Za-z0-9_.-]{1,96}", tag):
        return None
    return tag.decode("ascii")


def native_event(row):
    if not isinstance(row, dict) or row.get("inboundProtocol") != "responses":
        return None
    decision = row.get("routeDecision")
    selected = decision.get("selected") if isinstance(decision, dict) else None
    attempts = row.get("attempts")
    if not isinstance(selected, dict) or selected.get("provider") != "openai" or not isinstance(attempts, list) or not attempts:
        return None
    attempt = attempts[-1]
    if not isinstance(attempt, dict) or attempt.get("adapter") != "openai-responses":
        return None
    ws = attempt.get("codexWsStage")
    if not isinstance(ws, dict) or ws.get("sent") is not True:
        return None
    status = row.get("status")
    # A silent socket can close before the first frame or reach its deadline.
    silent_close = (status == 502 and attempt.get("errorCode") == "upstream_server_error"
                    and ws.get("closeCode") is None and ws.get("terminalErrorStatus") is None)
    if status == attempt.get("status") and (status == 504 or silent_close):
        if (ws.get("upstreamFrames") == 0 and ws.get("relayedEvents") == 0
                and ws.get("pongs") == 0 and isinstance(ws.get("pings"), int) and ws["pings"] >= 1
                and ws.get("firstFrameMs") is None and ws.get("terminalEvent") is None):
            return "stall"
    if (row.get("status") == 200 and attempt.get("status") == 200 and ws.get("reused") is False
            and ws.get("terminalEvent") == "response.completed"
            and isinstance(ws.get("relayedEvents"), int) and ws["relayedEvents"] > 0):
        return "success"
    return None


class Lines:
    """Parse complete bounded records, discarding a whole oversized record."""
    def __init__(self):
        self.buffer = bytearray()
        self.skipping = False

    def feed(self, chunk):
        for part in chunk.splitlines(keepends=True):
            complete = part.endswith(b"\n")
            if not self.skipping:
                if len(self.buffer) + len(part) > MAX_RECORD:
                    self.buffer.clear()
                    self.skipping = True
                else:
                    self.buffer.extend(part)
            if complete:
                if not self.skipping:
                    try:
                        yield json.loads(self.buffer)
                    except (ValueError, UnicodeError, RecursionError):
                        pass
                self.buffer.clear()
                self.skipping = False


def reserve(name, interval, now):
    """One watcher per user service. Reserve on disk before SSH, including uncertain failures."""
    marker = STATE / name
    try:
        if now - marker.stat().st_mtime < interval:
            return False
    except FileNotFoundError:
        pass
    marker.touch(mode=0o600)
    return True


def run_check(label, argv, timeout):
    try:
        rc = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, timeout=timeout).returncode
    except (OSError, subprocess.SubprocessError):
        rc = -1
    print(f"{label} exit={rc}", flush=True)


class Route:
    def __init__(self):
        self.current = None
        self.changed = None

    def observe(self, tag, now):
        if tag is None or self.current == tag:
            return
        initial = self.current is None
        self.current = tag
        blocked = tag in ("direct", "block", "reject") or tag.endswith("-blocked")
        self.changed = None if initial or blocked else now
        print(f"Effective Codex VPN exit {tag} ({'baseline' if initial else 'change'})", flush=True)


def monitor(tail, executor):
    parser = Lines()
    started = time.time()
    route = Route()
    latest_success = 0
    next_poll = 0
    refresh = None
    with selectors.DefaultSelector() as poll:
        poll.register(tail.stdout, selectors.EVENT_READ)
        while True:
            if time.monotonic() >= next_poll:
                tag = effective_route()
                now = time.time()
                route.observe(tag, now)
                next_poll = time.monotonic() + POLL_SECONDS
                if route.changed is not None:
                    if tag == route.current and latest_success > route.changed:
                        print(f"Native generation observed after switch to {route.current}", flush=True)
                        route.changed = None
                    elif now < route.changed + PASSIVE_GRACE:
                        next_poll = min(next_poll, time.monotonic() + route.changed + PASSIVE_GRACE - now)
                    elif tag == route.current and reserve("last-canary", 900, now):
                        executor.submit(run_check, f"Codex canary on 100 via {tag}",
                                        SSH + ["vpnuser@10.77.0.11", "/home/vpnuser/.local/libexec/codex-route-canary"], 180)
                        route.changed = None
            if not poll.select(max(0, next_poll - time.monotonic())):
                continue
            chunk = os.read(tail.stdout.fileno(), 65536)
            if not chunk:
                raise RuntimeError("OCX usage log follower exited")
            for row in parser.feed(chunk):
                event = native_event(row)
                if event is None:
                    continue
                ts, duration = row.get("timestamp"), row.get("durationMs")
                if not isinstance(ts, int) or not isinstance(duration, (int, float)) or duration < 0:
                    continue
                end = (ts + duration) / 1000
                now = time.time()
                if end < started or not -5 <= now - end <= 120:
                    continue
                if event == "success":
                    latest_success = max(latest_success, ts / 1000)
                elif (refresh is None or refresh.done()) and reserve("last-refresh", 60, now):
                    print(f"Native Codex {row['status']} with zero upstream frames and zero pongs; requesting route test", flush=True)
                    refresh = executor.submit(run_check, "HAOS route refresh",
                                              haos_command("/usr/bin/codex-route-health", "--refresh"), 75)


def main():
    STATE.mkdir(mode=0o700, parents=True, exist_ok=True)
    with subprocess.Popen(["/usr/bin/tail", "-n", "0", "--follow=name", "--retry",
                           "--max-unchanged-stats=1", str(USAGE)], stdout=subprocess.PIPE) as tail:
        try:
            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as executor:
                monitor(tail, executor)
        finally:
            tail.terminate()


if __name__ == "__main__":
    main()
