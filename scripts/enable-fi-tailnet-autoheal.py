#!/usr/bin/env python3
"""Surgical, reversible FI Tailscale failover for regional Xray + Geo AUTO."""
from __future__ import annotations

import argparse
import copy
import datetime as dt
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

FI_IP = "100.64.77.13"
FI_TAG = "to-fi-reality-tailnet"
FI_PUBLIC = "to-fi-reality"
FI_BALANCER = "fi-auto"
SOCKS_PORT = 21207
BACKUP_ROOT = Path("/var/backups/vpn-panel/fi-tailnet")
PATHS = {
    "relay": Path("/etc/vpn-panel/xray-relay/config.json"),
    "secure": Path("/etc/vpn-panel/secure.json"),
    "child": Path("/etc/vpn-panel/autoheal/transports.json"),
    "candidates": Path("/etc/vpn-panel/autoheal/vps-candidates.json"),
}
SERVICES = ["xray-autoheal-transports.service", "proxy5-auto-us.service", "xray-ru-relays.service"]


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def clone_fi_reality(outbounds):
    sources = [o for o in outbounds if o.get("tag") == FI_PUBLIC]
    require(len(sources) == 1 and sources[0].get("protocol") == "vless", "FI public Reality outbound missing")
    clone = copy.deepcopy(sources[0])
    require(len(clone["settings"]["vnext"]) == 1, "unexpected FI next-hop layout")
    clone["tag"] = FI_TAG
    clone["settings"]["vnext"][0]["address"] = FI_IP
    # The original FI route uses a SOCKS-over-SSH dialer. Tailscale must dial
    # directly; cloning that upstream dialer would bypass the new overlay.
    sockopt = clone.get("streamSettings", {}).get("sockopt")
    if isinstance(sockopt, dict):
        sockopt.pop("dialerProxy", None)
        if not sockopt:
            clone["streamSettings"].pop("sockopt", None)
    return clone


def add_once(outbounds, clone):
    existing = [o for o in outbounds if o.get("tag") == FI_TAG]
    require(len(existing) <= 1, "duplicate FI overlay")
    if existing:
        require(existing[0] == clone, "conflicting FI overlay")
    else:
        outbounds.append(clone)


def prepare(doc):
    relay = copy.deepcopy(doc["relay"])
    secure = copy.deepcopy(doc["secure"])
    child = copy.deepcopy(doc["child"])
    candidates = copy.deepcopy(doc["candidates"])
    require(secure["server_configs"]["regional-relays"].get("tailscale_autoheal_enabled") is True,
            "Tailscale disabled in live secure configuration")
    existing_ip = secure["server_configs"]["regional-relays"].get("fi_tailscale_address")
    require(existing_ip in (None, FI_IP), "conflicting FI peer address")

    clone = clone_fi_reality(relay["outbounds"])
    add_once(relay["outbounds"], clone)
    add_once(child["outbounds"], clone)

    balancers = relay["routing"]["balancers"]
    matches = [b for b in balancers if b.get("tag") == FI_BALANCER]
    require(len(matches) <= 1, "duplicate FI balancer")
    desired = {"tag": FI_BALANCER, "selector": [FI_PUBLIC, FI_TAG],
               "fallbackTag": FI_TAG, "strategy": {"type": "leastPing"}}
    if matches:
        require(matches[0] == desired, "conflicting FI balancer")
    else:
        balancers.append(desired)

    fi_rules = [
        r for r in relay["routing"]["rules"]
        if r.get("inboundTag") == ["fi-helsinki-relay"]
        and r.get("network") == "tcp,udp"
        and (r.get("outboundTag") == FI_PUBLIC or r.get("balancerTag") == FI_BALANCER)
    ]
    require(len(fi_rules) == 1, "unexpected FI fallback rule")
    rule = fi_rules[0]
    rule.pop("outboundTag", None)
    rule["balancerTag"] = FI_BALANCER

    obs = relay["observatory"]["subjectSelector"]
    for tag in (FI_PUBLIC, FI_TAG):
        if tag not in obs:
            obs.append(tag)

    inbound_tag = "autoheal-transport-fi-tailnet"
    found = [i for i in child["inbounds"] if i.get("tag") == inbound_tag]
    expected_inbound = {
        "tag": inbound_tag, "listen": "127.0.0.1", "port": SOCKS_PORT,
        "protocol": "socks", "settings": {"auth": "noauth", "udp": False},
    }
    require(len(found) <= 1, "duplicate private FI ingress")
    if found:
        require(found[0] == expected_inbound, "conflicting private FI ingress")
    else:
        require(not any(x.get("port") == SOCKS_PORT for x in child["inbounds"]),
                "FI private SOCKS port occupied")
        child["inbounds"].append(expected_inbound)

    expected_rule = {"type": "field", "inboundTag": [inbound_tag], "outboundTag": FI_TAG}
    child_rules = child["routing"]["rules"]
    if expected_rule not in child_rules:
        require(not any(inbound_tag in r.get("inboundTag", []) for r in child_rules),
                "conflicting private FI rule")
        child_rules.append(expected_rule)

    expected_candidate = {
        "id": FI_TAG, "country": "FI", "socksHost": "127.0.0.1",
        "socksPort": SOCKS_PORT, "failoverTier": 1,
    }
    matches = [c for c in candidates["candidates"] if c.get("id") == FI_TAG]
    require(len(matches) <= 1, "duplicate FI geo-auto candidate")
    if matches:
        require(matches[0] == expected_candidate, "conflicting FI geo-auto candidate")
    else:
        require(not any(c.get("socksPort") == SOCKS_PORT for c in candidates["candidates"]),
                "FI candidate SOCKS port occupied")
        candidates["candidates"].append(expected_candidate)
    require(len(candidates["candidates"]) <= 32, "too many VPS candidates")

    secure["server_configs"]["regional-relays"]["fi_tailscale_address"] = FI_IP
    require(relay["inbounds"] == doc["relay"]["inbounds"], "relay clients unexpectedly changed")
    return {"relay": relay, "secure": secure, "child": child, "candidates": candidates}


def xray_test(contents):
    fd, temp = tempfile.mkstemp(prefix=".fi-validation-", suffix=".json",
                                dir="/var/backups/vpn-panel")
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w") as out:
            json.dump(contents, out)
        run = subprocess.run(["/usr/local/bin/xray", "run", "-test", "-config", temp],
                             env={**os.environ, "XRAY_LOCATION_ASSET": "/etc/vpn-panel/xray-geo"},
                             capture_output=True, timeout=20)
        require(run.returncode == 0, "native Xray validation failed")
    finally:
        Path(temp).unlink(missing_ok=True)


def save_same_owner(path, obj):
    meta = path.stat()
    require(stat.S_ISREG(meta.st_mode), "expected regular protected file")
    fd, tmp = tempfile.mkstemp(prefix=".fi-tailnet-", dir=str(path.parent))
    try:
        os.fchown(fd, meta.st_uid, meta.st_gid)
        os.fchmod(fd, stat.S_IMODE(meta.st_mode))
        with os.fdopen(fd, "w") as out:
            json.dump(obj, out, ensure_ascii=False, indent=2)
            out.write("\n")
            out.flush()
            os.fsync(out.fileno())
        os.replace(tmp, path)
    finally:
        Path(tmp).unlink(missing_ok=True)


def restart_all():
    for service in SERVICES:
        subprocess.run(["systemctl", "restart", service], check=True,
                       timeout=40, capture_output=True)
        subprocess.run(["systemctl", "is-active", "--quiet", service], check=True,
                       timeout=8, capture_output=True)


def overlay_ready():
    ping = subprocess.run(["tailscale", "ping", "--c=1", "--timeout=4s", FI_IP],
                          capture_output=True, timeout=9)
    require(ping.returncode == 0, "FI peer not reachable on Tailscale")


def verify_live():
    # systemd Type=simple says "active" before Xray has bound the new SOCKS port.
    for attempt in range(20):
        with socket.socket() as connection:
            connection.settimeout(0.5)
            try:
                connection.connect(("127.0.0.1", SOCKS_PORT))
                break
            except OSError:
                time.sleep(0.3)
    else:
        raise RuntimeError("FI overlay SOCKS port failed to start")

    for attempt in range(2):
        result = subprocess.run([
            "curl", "-fsS", "--noproxy", "", "--socks5-hostname",
            f"127.0.0.1:{SOCKS_PORT}", "--connect-timeout", "5", "--max-time", "14",
            "https://www.cloudflare.com/cdn-cgi/trace"
        ], capture_output=True, text=True, timeout=17)
        fields = dict(line.split("=", 1) for line in result.stdout.splitlines() if "=" in line)
        if result.returncode == 0 and fields.get("loc") == "FI":
            return fields.get("ip")
        if attempt == 0:
            time.sleep(1)
    raise RuntimeError(f"FI tunnel probe: curl={result.returncode}, location={fields.get('loc')}")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args()
    if args.apply and PATHS["secure"].is_symlink():
        raise SystemExit("Legacy writer disabled for linked secure config")
    require(os.geteuid() == 0, "root required")
    original_bytes = {name: path.read_bytes() for name, path in PATHS.items()}
    original = {name: json.loads(raw) for name, raw in original_bytes.items()}
    after = prepare(original)
    xray_test(after["relay"])
    xray_test(after["child"])
    changes = [name for name in PATHS if original[name] != after[name]]
    print(json.dumps({"valid": True, "changed": changes,
                      "FI_overlay": FI_IP, "FI_geo_auto_tier": 1}), flush=True)
    if not args.apply or not changes:
        return
    overlay_ready()
    for name in changes:
        require(sha(PATHS[name].read_bytes()) == sha(original_bytes[name]),
                "live config changed during review: " + name)
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    backup = BACKUP_ROOT / stamp
    backup.mkdir(mode=0o700, parents=True, exist_ok=False)
    for name, contents in original_bytes.items():
        dst = backup / (name + ".json")
        dst.write_bytes(contents)
        dst.chmod(0o600)

    try:
        for name in changes:
            save_same_owner(PATHS[name], after[name])
        restart_all()
        exit_ip = verify_live()
    except Exception as error:
        print("ROLLOUT_STAGE_FAILURE", type(error).__name__, str(error), flush=True)
        for name in changes:
            # Restore the exact observed original byte payload with matching owner/mode.
            meta = PATHS[name].stat()
            fd, tmp = tempfile.mkstemp(prefix=".fi-revert-", dir=str(PATHS[name].parent))
            with os.fdopen(fd, "wb") as file:
                os.fchown(file.fileno(), meta.st_uid, meta.st_gid)
                os.fchmod(file.fileno(), stat.S_IMODE(meta.st_mode))
                file.write(original_bytes[name])
                file.flush()
                os.fsync(file.fileno())
            os.replace(tmp, PATHS[name])
        try:
            restart_all()
        except Exception:
            pass
        raise RuntimeError("FI tailnet rollout failed: previous configs restored") from None
    print(json.dumps({"applied": True, "exit_country": "FI", "exit_ip": exit_ip,
                      "backup": str(backup)}))


if __name__ == "__main__":
    main()
