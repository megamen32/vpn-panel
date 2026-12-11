#!/usr/bin/env python3
"""Render the two active LAN Telegram policies and their health targets.

The reviewed address catalog is the existing Telegram lane JSON. Official CIDRs
stay separate from client-observed, exact IPv4 host overrides. Generated files
are checked in so OpenWrt and HAOS can start without the panel or Python.
"""
import argparse
import ipaddress
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CATALOG = ROOT / "deploy/server-88/telegram-transparent-lane.json"


def catalog():
    data = json.loads(CATALOG.read_text())["ipSet"]
    official = [ipaddress.IPv4Network(x) for x in data["ipv4"]]
    ipv6 = [ipaddress.IPv6Network(x) for x in data["ipv6"]]
    observed = []
    for item in data["lanObservedIpv4"]:
        net = ipaddress.IPv4Network(item["cidr"])
        if net.prefixlen != 32 or not net.is_global or not item["evidence"].strip():
            raise ValueError(f"unreviewed or non-host LAN endpoint: {net}")
        if any(net.overlaps(x) for x in official + observed):
            raise ValueError(f"duplicate or overlapping LAN endpoint: {net}")
        observed.append(net)
    return (
        [str(x) for x in official + observed],
        [str(x) for x in ipv6],
        [str(x.network_address) for x in observed],
    )


def replace_one(text, pattern, replacement, path):
    result, count = re.subn(pattern, lambda _: replacement, text, flags=re.MULTILINE)
    if count != 1:
        raise ValueError(f"{path}: expected exactly one generated field, got {count}")
    return result


def render():
    ipv4, ipv6, observed = catalog()
    router = "deploy/router/telegram-transparent-lane.sh"
    edge = "deploy/haos/transparent-smart-edge-addon/rootfs/usr/bin/telegram-tproxy-policy.sh"
    monitor = "scripts/telegram-lane-check.sh"
    heal = "scripts/telegram-lane-self-heal.sh"
    fields = {
        router: [
            (r'^ipv4="[^"\n]*"$', 'ipv4="' + " ".join(ipv4) + '"'),
            (r'^ipv6="[^"\n]*"$', 'ipv6="' + " ".join(ipv6) + '"'),
        ],
        edge: [
            (r'(?:^  set telegram_v4 \{ type ipv4_addr; flags interval; elements = \{ )[^}\n]*(?: \} \}$)',
             "  set telegram_v4 { type ipv4_addr; flags interval; elements = { " + ", ".join(ipv4) + " } }"),
        ],
        monitor: [
            (r'^probe_ips="[^"\n]*"$',
             'probe_ips="' + " ".join(["149.154.167.51", "91.108.56.130"] + observed) + '"'),
        ],
        heal: [
            (r'^probe_ips=.*$', 'probe_ips="$' + '{TELEGRAM_LANE_PROBE_IPS:-'
             + " ".join(["149.154.167.51", "149.154.167.35"] + observed) + '}"'),
        ],
    }
    for name, changes in fields.items():
        path = ROOT / name
        before = path.read_text()
        after = before
        for pattern, replacement in changes:
            after = replace_one(after, pattern, replacement, name)
        yield path, before, after


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true")
    mode.add_argument("--write", action="store_true")
    args = parser.parse_args()
    stale = []
    # Compute everything before writing so a malformed source cannot cause a
    # partial render.
    for path, before, after in list(render()):
        if before != after:
            stale.append(str(path.relative_to(ROOT)))
            if args.write:
                path.write_text(after)
    if stale:
        print(("Rendered" if args.write else "Out of sync") + ": " + ", ".join(stale))
    else:
        print("LAN Telegram policy artifacts match the address catalog")
    return int(bool(stale) and args.check)


if __name__ == "__main__":
    raise SystemExit(main())
