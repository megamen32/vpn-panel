#!/usr/bin/env python3
"""Measure the subscription on rooted S21, binding Xray to validated cellular."""
from __future__ import annotations

import argparse
import base64
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import shlex
import socket
import signal
import subprocess
import sys
import tempfile
import time
import uuid
from datetime import datetime, timezone

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "vpn-testing"))
from android_network import validated_cellular_interface
from unified_runner import (endpoint_config, endpoint_eligible, load_plan,
                            parse_exit_trace, selected_http_checks, summarize_run, _subscription)


def now():
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def measure_exit_country(entry, root, curl, port):
    # Do not trust an instrumentation value from an earlier measurement.
    entry["exitCountry"] = None
    try:
        trace = root(f"{shlex.quote(curl)} -fsS --max-time 8 --noproxy '' --socks5-hostname 127.0.0.1:{port} https://www.cloudflare.com/cdn-cgi/trace", timeout=10)
        ip, country = parse_exit_trace(trace)
        if country:
            entry["exitIp"], entry["exitCountry"] = ip, country
    except (RuntimeError, OSError, subprocess.SubprocessError):
        pass


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--profile", default="health", choices=["quick", "health"])
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--endpoints", default="")
    parser.add_argument("--checks", default="__PLAN_DEFAULTS__")
    parser.add_argument("--adb-serial", default="127.0.0.1:22221")
    args = parser.parse_args()
    lease = os.environ.get("S21_LEASE_ID")
    if not lease:
        raise RuntimeError("Acquire the shared S21 lease before probing")
    subprocess.run(["s21-lease", "check", lease], check=True, stdout=subprocess.DEVNULL)
    def terminate(*_):
        raise KeyboardInterrupt()
    signal.signal(signal.SIGTERM, terminate)
    adb = ["/usr/local/bin/adb", "-s", args.adb_serial]

    def device(*command, input=None, timeout=30):
        completed = subprocess.run([*adb, *command], input=input, text=True,
                                   capture_output=True, timeout=timeout)
        if completed.returncode:
            # Device/config stderr can contain credentials; retain only the operation.
            raise RuntimeError(f"Android operation failed: {command[0]}")
        return completed.stdout.strip()

    def root(command, timeout=30):
        return device("shell", "su", "-c", shlex.quote(command), timeout=timeout)

    try:
        device("get-state")
    except RuntimeError:
        if ":" not in args.adb_serial:
            raise
        # The reverse tunnel can return after the host adb server has dropped
        # its registration. Reconnect the canonical transport under our lease.
        device("connect", args.adb_serial)
        device("get-state")
    if device("shell", "getprop", "ro.product.model") != "SM-G998B":
        raise RuntimeError("The selected device is not the owning S21")
    interface = validated_cellular_interface(device("shell", "dumpsys", "connectivity"))
    if root("id -u") != "0":
        raise RuntimeError("Cellular socket binding requires rooted Android")
    curl = "/data/data/com.termux/files/usr/bin/curl"
    # A pre-existing Android VPN may own the system DNS even when the probe
    # socket is explicitly bound to rmnet4. Resolve the harmless preflight
    # name on the runner host and pin that answer; the actual request still
    # leaves through the validated cellular interface.
    ipify_ip = next((item[4][0] for item in socket.getaddrinfo("api.ipify.org", 443, socket.AF_INET, socket.SOCK_STREAM)), None)
    if not ipify_ip:
        raise RuntimeError("Could not resolve api.ipify.org on the probe runner")
    direct_ip = root(
        f"{curl} --interface {shlex.quote(interface)} "
        f"--resolve api.ipify.org:443:{shlex.quote(ipify_ip)} "
        "-fsS --max-time 15 https://api.ipify.org"
    )
    ipaddress.ip_address(direct_ip)
    plan_path = Path(os.environ.get("VPN_TEST_PLAN", REPO / "vpn-testing/test-plan.json"))
    plan = load_plan(plan_path)
    base = _subscription(f"{os.environ.get('BASE_URL', 'https://vpn.example.com')}/sub/{os.environ['VPN_TOKEN']}/xray-json")
    tags = [o["tag"] for o in base["outbounds"] if o["tag"] not in {"direct", "block"}]
    requested = set(filter(None, args.endpoints.split(",")))
    if requested - set(tags):
        raise RuntimeError("Requested endpoint is absent from the actual subscription")
    if requested:
        tags = [tag for tag in tags if tag in requested]
    if not tags:
        raise RuntimeError("No subscription endpoints to measure")
    checks = selected_http_checks(plan, args.profile, None if args.checks == "__PLAN_DEFAULTS__" else args.checks.split(","))
    run_id = str(uuid.uuid4())
    encoded_plan = base64.b64encode(plan_path.read_bytes()).decode("ascii")
    started = now()
    remote = f"/data/local/tmp/vpn-cellular-{run_id}"
    port = 11089
    # Shared lease protects phone jobs; still refuse a pre-existing socket.
    if root(f"ss -ltn | grep -E ':{port}([[:space:]]|$)' || true"):
        raise RuntimeError("The phone probe port is already owned")
    device("shell", "mkdir", "-m", "700", remote)
    entries = []
    args.output.parent.mkdir(parents=True, exist_ok=True)
    result = dict(schemaVersion=1, runId=run_id, profile=args.profile, engine="xray",
                  planSha256=hashlib.sha256(plan_path.read_bytes()).hexdigest(), startedAt=started,
                  target=dict(id="external-wireless-android", networkClass="external-mobile",
                              client="xray", accessMethod="socks-proxy", wireMethod="4g", hostRole="android",
                              model="SM-G998B", transport="cellular", outboundInterface=interface,
                              outboundPath="root-xray-SO_BINDTODEVICE", directIp=direct_ip),
                  endpointSelection=dict(scope="subscription", catalog=tags, selected=tags,
                                         subscriptionAvailable=tags, missingFromSubscription=[]),
                  networkChecks={}, endpoints=entries)

    def stop():
        root(f"if test -s {remote}/pid; then kill $(cat {remote}/pid) 2>/dev/null || true; rm -f {remote}/pid; fi")

    def persist(complete=False):
        result["summary"] = summarize_run(entries)
        result["coverage"] = dict(expected=len(tags), measured=len(entries), complete=complete)
        if complete:
            result["finishedAt"] = now()
        temporary = args.output.with_suffix(".tmp")
        temporary.write_text(json.dumps(result, indent=2) + "\n")
        temporary.chmod(0o600)
        temporary.replace(args.output)

    try:
        with tempfile.TemporaryDirectory(prefix="vpn-cellular-", dir=REPO / ".tmp") as work:
            config_path = Path(work) / "config.json"
            for tag in tags:
                subprocess.run(["s21-lease", "check", lease], check=True, stdout=subprocess.DEVNULL)
                print(f"Android cellular {len(entries)+1}/{len(tags)}: {tag}", flush=True)
                config = endpoint_config(base, tag, port)
                selected = next(o for o in config["outbounds"] if o["tag"] == tag)
                config["outbounds"] = [selected]
                selected.setdefault("streamSettings", {}).setdefault("sockopt", {})["interface"] = interface
                config_path.write_text(json.dumps(config))
                config_path.chmod(0o600)
                device("push", str(config_path), remote + "/config.json")
                root(f"chmod 600 {remote}/config.json; GOMEMLIMIT=128MiB GOMAXPROCS=2 /data/local/tmp/vpn-panel-xray run -c {remote}/config.json >{remote}/xray.log 2>&1 </dev/null & echo $! >{remote}/pid")
                time.sleep(2)
                entry = dict(endpoint=tag, checks=[])
                try:
                    root(f"kill -0 $(cat {remote}/pid)")
                    device_result = "/sdcard/Android/data/com.bezrabotnyi.vpntestagent/files/latest-result.json"
                    device("shell", "rm", "-f", device_result)
                    # Existing on-device instrumentation measures TCP, UDP DNS
                    # and the exit from the root-bound SOCKS listener itself.
                    instrument = ["shell", "am", "instrument", "-w", "-r"]
                    values = dict(endpoint=tag, profile=args.profile, socksPort=str(port),
                                  runId=run_id, sequenceBase=str(len(entries) * 1000),
                                  endpointIndex=str(len(entries)), endpointTotal=str(len(tags)),
                                  requiredTransport="cellular", outboundInterface=interface,
                                  outboundPath="root-xray-SO_BINDTODEVICE", planBase64=encoded_plan,
                                  checks=",".join(str(c["id"]) for c in checks))
                    for key, value in values.items():
                        instrument.extend(["-e", key, value])
                    instrument.append("com.bezrabotnyi.vpntestagent/com.bezrabotnyi.vpntestagent.VpnTestInstrumentation")
                    device(*instrument, timeout=1200)
                    entry = json.loads(device("shell", "cat", device_result))
                    entry.pop("target", None)
                    if plan.get("endpointExpectations", {}).get(tag, {}).get("region"):
                        measure_exit_country(entry, root, curl, port)
                    entry["eligible"] = endpoint_eligible(plan, entry, args.profile) and bool(entry.get("exitIp")) and entry["exitIp"] != direct_ip
                except RuntimeError:
                    entry.update(error="Android Xray startup failed", eligible=False)
                finally:
                    stop()
                entries.append(entry)
                persist()
        persist(complete=True)
    finally:
        stop()
        root(f"rm -rf {remote}")
    telemetry_env = os.environ.copy()
    telemetry_env["TELEMETRY_API_KEY"] = os.environ.get("TELEMETRY_API_KEY") or os.environ.get("VPN_PANEL_HEALTH_API_KEY", "")
    subprocess.run([sys.executable, str(REPO / "vpn-testing/record-artifact.py"), str(args.output)],
                   env=telemetry_env, check=True, timeout=120)
    # The instrumentation also spools its own events. Local artifact delivery
    # is authoritative on this route; remove only this accepted run's spool,
    # preserving older/foreign events and failed handoffs for reconciliation.
    spool = "/sdcard/Android/data/com.bezrabotnyi.vpntestagent/files/telemetry-spool"
    root(f"for file in {spool}/*.json; do test ! -f \"$file\" || ! grep -qF {shlex.quote(run_id)} \"$file\" || rm -f \"$file\"; done")
    print(args.output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
