#!/usr/bin/env python3
"""Measure the same direct subscription outbounds from an existing foreign SSH host."""

import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time

from unified_runner import _endpoint_tags, _subscription

# The remote session gets only selected outbounds, not the subscription token,
# panel API key, or any relay/fallback outbounds. Its only output is verdicts.
REMOTE = """
import json, os, pathlib, subprocess, sys, tempfile
with tempfile.TemporaryDirectory(prefix="vpn-foreign-") as directory:
    root = pathlib.Path(directory)
    for name, data in files.items():
        (root / name).write_text(data)
    env = {k: v for k, v in os.environ.items()
           if not k.lower().endswith("_proxy")}
    env["VPN_TEST_TELEMETRY_DISABLED"] = "1"
    result = subprocess.run(
        [sys.executable, str(root / "runner.py"), "--plan", str(root / "plan.json"),
         "--subscription", (root / "outbounds.json").as_uri(),
         "--mode", "native", "--profile", "health", "--parallelism", "3",
         "--target", "lan-server44", "--endpoints", endpoints],
        env=env, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=False,
    )
    if result.returncode not in (0, 2):
        sys.exit(1)
    payload = json.loads(result.stdout)
    # A runner/preflight failure is not an observed transport failure.
    print(json.dumps({row["endpoint"]: row["eligible"] for row in payload["endpoints"]
                      if row.get("preflight", {}).get("ok") and row.get("checks")
                      and not row.get("error")
                      and (row["eligible"] or payload["target"].get("directIp"))}))
"""


# Three endpoints run at once and one can spend about 170 s in retries. The
# total stays inside the exploration service's 25-minute limit.
BATCH = 6
TOTAL_SECONDS = 900


def collect(plan, home, groups):
    deadline = time.monotonic() + TOTAL_SECONDS
    subscription = _subscription(
        f"{os.environ['BASE_URL'].rstrip('/')}/sub/{os.environ['VPN_TOKEN']}/xray-json"
    )
    available = set(_endpoint_tags(subscription))
    measured = {row["endpoint"] for row in home["endpoints"] if not row.get("error")}
    for host, ids in groups.items():
        if not isinstance(ids, list) or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.@-]*", host):
            raise ValueError("invalid SSH mapping")
        # Operator supplies only direct, non-relay endpoints on other hosts.
        selected = available & measured & {i for i in ids if "relay" not in i.lower()}
        if not selected:
            continue
        # Small batches: a slow or dead one loses only its own verdicts.
        ordered = sorted(selected)
        for batch in (ordered[i:i + BATCH] for i in range(0, len(ordered), BATCH)):
            remaining = deadline - time.monotonic()
            if remaining < 60:
                print("Foreign probe ran out of time", file=sys.stderr)
                return
            yield from probe(plan, subscription, host, batch, min(480, remaining))


def probe(plan, subscription, host, batch, timeout):
    files = {
        "runner.py": Path(__file__).with_name("unified_runner.py").read_text(),
        "plan.json": plan.read_text(),
        "outbounds.json": json.dumps({
            "inbounds": [v for v in subscription["inbounds"] if v["tag"] == "socks-in"],
            "outbounds": [v for v in subscription["outbounds"]
                          if v["tag"] in {*batch, "direct", "block"}],
            **({"dns": subscription["dns"]} if "dns" in subscription else {}),
        }),
    }
    try:
        result = subprocess.run(
            ["ssh", "-T", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
             "-o", "ConnectTimeout=8", host, "umask 077; python3 -"],
            input=f"files = {files!r}\nendpoints = {','.join(batch)!r}\n" + REMOTE,
            text=True, capture_output=True, check=True, timeout=timeout,
        )
        for endpoint, ok in json.loads(result.stdout).items():
            if endpoint in batch and isinstance(ok, bool):
                yield endpoint, ok
    except (subprocess.SubprocessError, OSError, ValueError):
        print("Foreign probe unavailable for one configured vantage", file=sys.stderr)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("plan", type=Path)
    parser.add_argument("home", type=Path)
    parser.add_argument("groups", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    home = json.loads(args.home.read_text())
    stamp = int(datetime.datetime.fromisoformat(home["finishedAt"].replace("Z", "+00:00")).timestamp())
    if not 0 <= time.time() - stamp <= 1800:
        parser.error("home run is older than 30 minutes or from the future")
    if hashlib.sha256(args.plan.read_bytes()).hexdigest() != home["planSha256"]:
        parser.error("home run used a different test plan")
    groups = json.loads(args.groups.read_text())
    ids = [endpoint for endpoints in groups.values() for endpoint in endpoints]
    if len(set(ids)) != len(ids):
        parser.error("assign each endpoint to exactly one foreign host")
    # Rewrite the cache after every verdict: the service may be stopped at its
    # own time limit before all hosts have answered.
    verdicts = {}
    write_cache(args.output, verdicts)
    for endpoint, ok in collect(args.plan, home, groups):
        verdicts[endpoint] = ok
        write_cache(args.output, verdicts)


def write_cache(output, verdicts):
    with tempfile.NamedTemporaryFile(mode="w", dir=output.parent, delete=False) as out:
        path = Path(out.name)
        try:
            json.dump({"foreign_stamp": int(time.time()), "results": verdicts}, out)
            out.flush()
            path.replace(output)
        finally:
            path.unlink(missing_ok=True)


if __name__ == "__main__":
    main()
