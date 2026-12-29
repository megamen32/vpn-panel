#!/usr/bin/env python3
"""Opt-in, CAS-protected regional Xray Tailscale AUTO fallback rollout.

Adds same-VPS alternate dial addresses without touching existing upstream
credentials, RU exceptions, inbound clients, product subscriptions, or the
existing Smart-US Proxy5. Verified tailnet routes are the cold-start fallbacks.

Source policy lives in xray-configs.ts. This bounded production migration is
needed because the current live Xray includes separately released Proxy5 AUTO
routing not yet represented by the integration branch.
"""
from __future__ import annotations

import argparse
import copy
import datetime
import fcntl
import hashlib
import ipaddress
import json
import os
import pwd
import stat
from pathlib import Path
import subprocess
import tempfile

XRAY = Path("/etc/vpn-panel/xray-relay/config.json")
SECURE = Path("/etc/vpn-panel/secure.json")
BACKUPS = Path("/var/backups/vpn-panel/tailnet-autoheal")
LOCK = Path("/run/lock/vpn-panel-tailnet-autoheal.lock")
XRAY_BIN = "/usr/local/bin/xray"
PAIRINGS = (
    ("de", "to-de-httpupgrade", "to-de-httpupgrade-tailnet", "de-auto"),
    ("us", "to-us-cdn2", "to-us-cdn2-tailnet", "us-auto"),
)


def valid_tailnet_ip(value: str) -> str:
    addr = ipaddress.IPv4Address(value)
    if addr not in ipaddress.IPv4Network("100.64.0.0/10") or str(addr) != value:
        raise ValueError("must be a canonical Tailscale IPv4 address in 100.64.0.0/10")
    return value


def patch_xray(original: dict, pairs: dict[str, str]) -> dict:
    candidate = copy.deepcopy(original)
    if "observatory" not in candidate or "subjectSelector" not in candidate["observatory"]:
        raise ValueError("missing Xray observatory; fail-closed")
    if len(candidate.get("routing", {}).get("rules", [])) < 8:
        raise ValueError("unexpected regional rule layout")
    for region, public_tag, private_tag, balancer_tag in PAIRINGS:
        address = pairs.get(region)
        if not address:
            continue
        address = valid_tailnet_ip(address)
        originals = [x for x in candidate["outbounds"] if x.get("tag") == public_tag]
        if len(originals) != 1 or originals[0].get("protocol") != "vless":
            raise ValueError("unexpected public outbound for " + region)
        clone = copy.deepcopy(originals[0])
        clone["tag"] = private_tag
        clone["settings"]["vnext"][0]["address"] = address
        current = [x for x in candidate["outbounds"] if x.get("tag") == private_tag]
        if len(current) > 1 or (current and current[0] != clone):
            raise ValueError("conflicting pre-existing tailnet route: " + private_tag)
        if not current:
            candidate["outbounds"].append(clone)
        balancers = [x for x in candidate["routing"]["balancers"] if x.get("tag") == balancer_tag]
        if len(balancers) != 1 or public_tag not in balancers[0].get("selector", []):
            raise ValueError("unexpected balancer for " + region)
        if private_tag not in balancers[0]["selector"]:
            balancers[0]["selector"].append(private_tag)
        # Cold start or unavailable probes must use the already verified tailnet.
        balancers[0]["fallbackTag"] = private_tag
        if private_tag not in candidate["observatory"]["subjectSelector"]:
            candidate["observatory"]["subjectSelector"].append(private_tag)
    # No rule or inbound is ever modified; Smart US TCP Proxy5 is preserved.
    if candidate["routing"]["rules"] != original["routing"]["rules"]:
        raise AssertionError("routing rules unexpectedly changed")
    if candidate["inbounds"] != original["inbounds"]:
        raise AssertionError("inbound credentials unexpectedly changed")
    return candidate


def patch_secure(original: dict, pairs: dict[str, str]) -> dict:
    c = copy.deepcopy(original)
    region = c.setdefault("server_configs", {}).setdefault("regional-relays", {})
    region["tailscale_autoheal_enabled"] = True
    for country, ip in pairs.items():
        region[country + "_tailscale_address"] = valid_tailnet_ip(ip)
    return c


def needs_update(before_xray: dict, after_xray: dict, before_secure: dict, after_secure: dict) -> bool:
    return before_xray != after_xray or before_secure != after_secure


def secure_file_accessible_to_service(path: Path, uid: int) -> bool:
    meta = path.stat()
    return meta.st_uid == uid and stat.S_IMODE(meta.st_mode) == 0o600


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def atomic_json(path: Path, obj: dict) -> None:
    handle, name = tempfile.mkstemp(prefix=".tailnet-candidate-", dir=path.parent)
    try:
        with os.fdopen(handle, "w") as f:
            json.dump(obj, f, indent=2, ensure_ascii=False)
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
        os.chmod(name, 0o600)
        os.chown(name, path.stat().st_uid, path.stat().st_gid)
        os.replace(name, path)
    finally:
        Path(name).unlink(missing_ok=True)


def xray_valid(config: dict) -> None:
    with tempfile.NamedTemporaryFile("w", suffix=".json", prefix=".tailnet-",
                                     dir=BACKUPS, delete=False) as f:
        json.dump(config, f)
        name = f.name
    os.chmod(name, 0o600)
    try:
        result = subprocess.run([XRAY_BIN, "run", "-test", "-config", name],
                                env={**os.environ, "XRAY_LOCATION_ASSET": "/etc/vpn-panel/xray-geo"},
                                capture_output=True, timeout=22)
        if result.returncode:
            raise RuntimeError("Xray rejected candidate configuration")
    finally:
        Path(name).unlink(missing_ok=True)


def ready_tailnet_ip(ip: str) -> bool:
    st = subprocess.run(["tailscale", "status", "--json"], capture_output=True, timeout=6)
    if st.returncode:
        return False
    doc = json.loads(st.stdout)
    if doc.get("BackendState") != "Running":
        return False
    peers = doc.get("Peer", {}).values()
    if not any(ip in p.get("TailscaleIPs", []) and p.get("Online") for p in peers):
        return False
    ping = subprocess.run(["tailscale", "ping", "-c", "1", "--timeout=4s", ip],
                          capture_output=True, timeout=9)
    # Tailscale ping returns 1 when DERP succeeds but the direct UDP path cannot
    # be established. A positive authenticated DERP pong is a valid overlay.
    return ping.returncode == 0 or (b"pong from " in ping.stdout and ip.encode() in ping.stdout)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--apply", action="store_true", help="validate, backup, CAS, restart")
    parser.add_argument("--de", default="100.64.77.11")
    parser.add_argument("--us", default="100.64.77.12")
    args = parser.parse_args()
    if args.apply and SECURE.is_symlink():
        raise SystemExit("Legacy writer disabled for linked secure config")
    pairs = {"de": valid_tailnet_ip(args.de), "us": valid_tailnet_ip(args.us)}
    BACKUPS.mkdir(parents=True, exist_ok=True)
    os.chmod(BACKUPS, 0o700)
    with LOCK.open("w") as lockfile:
        fcntl.flock(lockfile, fcntl.LOCK_EX)
        xray_before = XRAY.read_bytes()
        secure_before = SECURE.read_bytes()
        current = json.loads(xray_before)
        sec = json.loads(secure_before)
        modified_xray = patch_xray(current, pairs)
        modified_secure = patch_secure(sec, pairs)
        xray_valid(modified_xray)
        changed = needs_update(current, modified_xray, sec, modified_secure)
        print(json.dumps({
            "valid": True,
            "changed": changed,
            "regions": list(pairs),
            "all_original_rules_retained": True,
            "all_inbounds_retained": True,
            "proxy5_auto_retained": any(x.get("tag") == "to-us-proxy5-auto" for x in modified_xray["outbounds"]),
        }))
        if not args.apply or not changed:
            if args.apply:
                print(json.dumps({"applied": False, "reason": "already_current"}))
            return
        if not secure_file_accessible_to_service(SECURE, pwd.getpwnam("vpnuser").pw_uid):
            raise RuntimeError("protected config must be owned by VPN Panel service user with mode 0600")
        if not all(ready_tailnet_ip(ip) for ip in pairs.values()):
            raise RuntimeError("tailnet peers are not currently reachable; rollout refused")
        stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        old_xray = BACKUPS / ("xray-" + stamp + ".json")
        old_secure = BACKUPS / ("secure-" + stamp + ".json")
        for path, body in [(old_xray, xray_before), (old_secure, secure_before)]:
            with path.open("xb") as f:
                f.write(body)
            os.chmod(path, 0o600)
        if sha(XRAY.read_bytes()) != sha(xray_before) or sha(SECURE.read_bytes()) != sha(secure_before):
            raise RuntimeError("live files changed during validation; CAS refused")
        try:
            atomic_json(XRAY, modified_xray)
            atomic_json(SECURE, modified_secure)
            subprocess.run(["systemctl", "restart", "xray-ru-relays.service"],
                           capture_output=True, timeout=35, check=True)
            subprocess.run(["systemctl", "is-active", "--quiet", "xray-ru-relays.service"],
                           capture_output=True, timeout=6, check=True)
        except Exception:
            atomic_json(XRAY, current)
            atomic_json(SECURE, sec)
            subprocess.run(["systemctl", "restart", "xray-ru-relays.service"],
                           capture_output=True, timeout=30)
            raise RuntimeError("rollout failed; previous config restored")
        print(json.dumps({"applied": True, "backup_xray": str(old_xray),
                          "backup_secure": str(old_secure),
                          "revision_sha256": sha(XRAY.read_bytes())[:16]}))


if __name__ == "__main__":
    main()
