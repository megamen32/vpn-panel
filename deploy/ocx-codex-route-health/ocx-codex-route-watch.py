#!/usr/bin/env python3
"""Feed confirmed native Codex stalls back to Smart Edge. Run as the OCX user on 88."""

import concurrent.futures
import json
import math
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


MAX_CLASSIFIER_BATCH = 128
CLASSIFIER_ENUMS = {
    "responses", "openai", "openai-responses", "upstream_server_error", "response.completed",
}
STAGE_FIELDS = (
    "sent", "closeCode", "terminalErrorStatus", "upstreamFrames", "relayedEvents",
    "pongs", "pings", "firstFrameMs", "terminalEvent", "reused",
)


def _classifier_scalar(value):
    # Only event fields, not content, account IDs, routes or complete attempts,
    # enter the child process. An unknown non-null value remains non-null.
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int):
        return max(-(2**53), min(2**53, value))
    if isinstance(value, float) and math.isfinite(value):
        return value
    if isinstance(value, str) and value in CLASSIFIER_ENUMS:
        return value
    return "_"


def event_facts(row):
    def mapping(value):
        return value if isinstance(value, dict) else {}

    row = mapping(row)
    selected = mapping(mapping(row.get("routeDecision")).get("selected"))
    attempts = row.get("attempts")
    attempt = mapping(attempts[-1]) if isinstance(attempts, list) and attempts else {}
    stage = mapping(attempt.get("codexWsStage"))
    return {key: _classifier_scalar(value) for key, value in {
        "protocol": row.get("inboundProtocol"), "provider": selected.get("provider"),
        "status": row.get("status"), "attemptStatus": attempt.get("status"),
        "adapter": attempt.get("adapter"), "errorCode": attempt.get("errorCode"),
        **{key: stage.get(key) for key in STAGE_FIELDS},
    }.items()}


def classify_events(rows, classifier):
    if classifier is None:
        return [native_event(row) for row in rows]
    if not os.path.isabs(classifier):
        raise RuntimeError("OCX Rust event classifier requires an absolute path")
    events = []
    for offset in range(0, len(rows), MAX_CLASSIFIER_BATCH):
        facts = [event_facts(row) for row in rows[offset:offset+MAX_CLASSIFIER_BATCH]]
        try:
            result = subprocess.run(
                [classifier, "ocx-event-classify", "--json"], input=json.dumps(facts).encode(),
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=3, check=True,
            )
            batch = json.loads(result.stdout)
        except (OSError, ValueError, RecursionError, subprocess.SubprocessError):
            raise RuntimeError("OCX Rust event classifier unavailable") from None
        if not isinstance(batch, list) or len(batch) != len(facts) or any(
            event not in (None, "stall", "success") for event in batch
        ):
            raise RuntimeError("OCX Rust event classifier returned malformed results")
        events.extend(batch)
    return events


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
    classifier = os.environ.get("BEZ_OCX_EVENT_CLASSIFIER")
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
            rows = list(parser.feed(chunk))
            for row, event in zip(rows, classify_events(rows, classifier), strict=True):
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
