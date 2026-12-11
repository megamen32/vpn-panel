#!/usr/bin/env python3
"""Safely activate only Smart-US TCP Proxy5 AUTO in the *live* regional Xray.

Preserves every other outbound, rule, client and private key. Uses a content-
addressed backup and automatically rolls back when native validation/restart
fails. A dry-run never writes live configuration.
"""
import argparse
import copy
import datetime
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

LIVE = Path("/etc/vpn-panel/xray-relay/config.json")
XRAY = "/usr/local/bin/xray"
BACKUPS = Path("/var/backups/vpn-panel")
TARGET = "to-us-proxy5-auto"
OUTBOUND = {"tag": TARGET, "protocol": "socks",
            "settings": {"servers": [{"address": "127.0.0.1", "port": 21180}]}}


def update(config):
    updated = copy.deepcopy(config)
    outbounds = updated["outbounds"]
    existing = [x for x in outbounds if x.get("tag") == TARGET]
    if len(existing) > 1 or (existing and existing[0] != OUTBOUND):
        raise ValueError("unexpected existing proxy5 AUTO tag")
    if not existing:
        outbounds.append(copy.deepcopy(OUTBOUND))
    rules = [r for r in updated["routing"]["rules"]
             if r.get("inboundTag") == ["smart-us-relay"] and r.get("network") == "tcp"]
    if len(rules) != 1:
        raise ValueError("Smart US TCP routing rule is not unique")
    ru_rules = [r for r in updated["routing"]["rules"]
                if r.get("inboundTag") == ["smart-us-relay"] and
                (r.get("ip") in (["geoip:ru"], ["geoip:private"])
                 or r.get("domain") == ["geosite:ru-inside"])]
    if len(ru_rules) != 3 or any(r.get("outboundTag") != "direct-ru" for r in ru_rules):
        raise ValueError("RU/private direct routes are not intact")
    rules[0].pop("balancerTag", None)
    rules[0]["outboundTag"] = TARGET
    return updated


def main():
    args = argparse.ArgumentParser()
    args.add_argument("--apply", action="store_true")
    opts = args.parse_args()
    before_bytes = LIVE.read_bytes()
    before = json.loads(before_bytes)
    after = update(before)
    changed = after != before
    print(json.dumps({"changed": changed,
                      "before_sha256": hashlib.sha256(before_bytes).hexdigest()[:16],
                      "target": "smart-us-relay/tcp", "other_rules_preserved": True}))
    if not changed:
        return
    with tempfile.NamedTemporaryFile(mode="w", prefix=".proxy5-auto-candidate-",
                                     suffix=".json", dir=LIVE.parent, delete=False) as f:
        temp = Path(f.name)
        os.chmod(f.name, 0o600)
        json.dump(after, f, indent=2, ensure_ascii=False)
        f.write("\n")
    try:
        env = dict(os.environ, XRAY_LOCATION_ASSET="/etc/vpn-panel/xray-geo")
        result = subprocess.run([XRAY, "run", "-test", "-config", str(temp)],
                                env=env, capture_output=True, timeout=20)
        if result.returncode != 0:
            raise RuntimeError("native Xray configuration validation failed")
        print("xray_validation=passed")
        if not opts.apply:
            return
        health = subprocess.run(["curl", "-fsS", "--max-time", "3",
                                 "http://127.0.0.1:21181/health"],
                                capture_output=True, timeout=5)
        if health.returncode != 0 or not json.loads(health.stdout).get("ready"):
            raise RuntimeError("Proxy5 US gateway not healthy; refusing switch")
        BACKUPS.mkdir(parents=True, exist_ok=True)
        stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        backup = BACKUPS / ("regional-proxy5-auto-" + stamp + ".json")
        with backup.open("xb") as stream:
            stream.write(before_bytes)
        os.chmod(backup, 0o600)
        os.chown(backup, LIVE.stat().st_uid, LIVE.stat().st_gid)
        os.chown(temp, LIVE.stat().st_uid, LIVE.stat().st_gid)
        os.replace(temp, LIVE)
        try:
            subprocess.run(["systemctl", "restart", "xray-ru-relays.service"],
                           capture_output=True, timeout=35, check=True)
            subprocess.run(["systemctl", "is-active", "--quiet", "xray-ru-relays.service"],
                           capture_output=True, timeout=6, check=True)
        except Exception:
            LIVE.write_bytes(backup.read_bytes())
            os.chmod(LIVE, 0o600)
            subprocess.run(["systemctl", "restart", "xray-ru-relays.service"],
                           capture_output=True, timeout=35)
            raise RuntimeError("Xray restart failed; live config restored")
        print(json.dumps({"applied": True, "backup": str(backup),
                          "after_sha256": hashlib.sha256(LIVE.read_bytes()).hexdigest()[:16]}))
    finally:
        temp.unlink(missing_ok=True)


if __name__ == "__main__":
    main()
