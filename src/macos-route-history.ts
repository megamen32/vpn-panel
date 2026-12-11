import { macosRustBinaryPython } from "./macos-package-runtime.js";
/** Access-network identity and network-scoped route statistics shared by the CLI and dashboard. */
import { readFileSync } from "node:fs";

export const macosNetworkIdentityPython = String.raw`
import hashlib
import json
import math
import os
import re
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path


${macosRustBinaryPython}

def route_network_command(args, input_text=None):
    try:
        result = subprocess.run(args, input=input_text, capture_output=True, text=True, timeout=2, check=False)
        return result.stdout if result.returncode == 0 else ""
    except (OSError, subprocess.SubprocessError):
        return ""


def sc_field(text, field):
    match = re.search(r"(?m)^\s*" + re.escape(field) + r"\s*:\s*(.*?)\s*$", text)
    return match.group(1).strip() if match else ""


def network_fingerprint(kind, service, interface, gateway, mac, ssid=""):
    # A service ID or RFC1918 gateway by itself is not a network identity.
    # The router's L2 identity is stable across AP roaming; SSID is additional
    # evidence when macOS grants access. Never persist raw MACs/IPs/SSIDs.
    mac = mac.lower()
    if not re.fullmatch(r"(?:[0-9a-f]{1,2}:){5}[0-9a-f]{1,2}", mac) or mac in ("0:0:0:0:0:0", "00:00:00:00:00:00", "02:00:00:00:00:00"):
        mac = ""
    if mac:
        mac = ":".join(part.zfill(2) for part in mac.split(":"))
    # SSID separates Wi-Fi networks even behind one router. When macOS
    # redacts it, gateway MAC is the conservative fallback; a bare SSID
    # (common names repeat at different sites) is not enough to persist a key.
    identity = [kind, service, mac, ssid if kind == "wifi" else ""] if mac else []
    key = hashlib.sha256(json.dumps(identity, separators=(",", ":")).encode()).hexdigest()[:24] if identity and service else "unknown"
    path = hashlib.sha256(json.dumps([kind, service, interface, gateway, mac, ssid], separators=(",", ":")).encode()).hexdigest()[:24]
    labels = {"wifi": "Wi-Fi", "usb": "iPhone / USB", "ethernet": "Ethernet", "other": "Другая сеть"}
    label = labels.get(kind, "Неизвестная сеть")
    if key != "unknown":
        label += " · " + key[:6]
    return {"key": key, "kind": kind, "label": label, "path": path, "evidence": ("ssid+gateway-mac" if ssid else "gateway-mac") if mac else "unknown"}


def network_context():
    # SC's primary physical service remains authoritative for our split-tunnel
    # and Smart DNS modes. A VPN/utun is not the access network.
    state = route_network_command(["/usr/sbin/scutil"], "show State:/Network/Global/IPv4\nquit\n")
    iface, service, gateway = (sc_field(state, k) for k in ("PrimaryInterface", "PrimaryService", "Router"))
    if not iface or not service or iface.startswith(("utun", "tun", "ppp", "ipsec")):
        state = route_network_command(["/usr/sbin/scutil"], "show State:/Network/Global/IPv6\nquit\n")
        iface, service, gateway = (sc_field(state, k) for k in ("PrimaryInterface", "PrimaryService", "Router"))
    if not re.fullmatch(r"(?:en\d+|bridge\d+|feth\d+)", iface) or not re.fullmatch(r"[0-9a-fA-F-]{36}", service):
        return network_fingerprint("other", "", iface, gateway, "")
    setup = route_network_command(["/usr/sbin/scutil"], "show Setup:/Network/Service/" + service + "/Interface\nshow Setup:/Network/Service/" + service + "\nquit\n")
    kind_text = (sc_field(setup, "Hardware") + " " + sc_field(setup, "Type") + " " + " ".join(re.findall(r"(?m)^\s*UserDefinedName\s*:\s*(.*?)\s*$", setup))).lower()
    # Service setup is more reliable than a device prefix (en0 is not always Wi-Fi).
    kind = "wifi" if "airport" in kind_text or "wi-fi" in kind_text or "ieee80211" in kind_text else (
        "usb" if "iphone" in kind_text or "usb" in kind_text or "tether" in kind_text else (
        "ethernet" if "ethernet" in kind_text else "other"))
    if kind == "other":
        ports = route_network_command(["/usr/sbin/networksetup", "-listallhardwareports"])
        for block in ports.split("\n\n"):
            if re.search(r"(?m)^Device:\s*" + re.escape(iface) + r"\s*$", block):
                port = block.lower()
                kind = "wifi" if "wi-fi" in port else "usb" if "iphone" in port or "tether" in port else "ethernet"
                break
    mac = ""
    if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", gateway):
        arp = route_network_command(["/usr/sbin/arp", "-n", gateway])
        match = re.search(r"\bat\s+([0-9a-fA-F:]+)\s+on\s+" + re.escape(iface) + r"\b", arp)
        if match:
            mac = match.group(1)
    elif ":" in gateway and re.fullmatch(r"[0-9a-fA-F:.%a-zA-Z0-9]+", gateway):
        ndp = route_network_command(["/usr/sbin/ndp", "-an"])
        for line in ndp.splitlines():
            fields = line.split()
            if len(fields) >= 3 and fields[0].split("%")[0] == gateway.split("%")[0] and fields[2] == iface:
                mac = fields[1]
                break
    ssid = ""
    if kind == "wifi":
        state = route_network_command(["/usr/sbin/scutil"], "show State:/Network/Interface/" + iface + "/AirPort\nquit\n")
        ssid = sc_field(state, "SSID_STR")
        if not ssid or ssid.lower() in ("<redacted>", "redacted", "<private>", "private", "(null)", "<null>"):
            wifi = route_network_command(["/usr/sbin/networksetup", "-getairportnetwork", iface])
            ssid = wifi.partition(":")[2].strip() if wifi.startswith("Current Wi-Fi Network:") else ""
        if ssid.startswith("<") or len(ssid) > 128:
            ssid = ""
    return network_fingerprint(kind, service, iface, gateway, mac, ssid)


def route_revisions(config):
    return {row["tag"]: hashlib.sha256(json.dumps(row, sort_keys=True, separators=(",", ":")).encode()).hexdigest()[:24]
            for row in config.get("outbounds", []) if isinstance(row.get("tag"), str)}

`;

const sharedRouteHealth = readFileSync(new URL("./route_health_core.py", import.meta.url), "utf8");
export const macosRouteHistoryPython = sharedRouteHealth + "\n" + String.raw`

def auto_result_scope(strategy, config, network):
    # A report is display evidence, not a new vote for Auto. Ignore only the
    # selected fallback (a result of choosing a route), not routing policy.
    if strategy not in ("leastping", "maxspeed") or network.get("key") == "unknown":
        return None
    routing = dict(config.get("routing", {}))
    routing["balancers"] = [{k: v for k, v in row.items() if k != "fallbackTag"}
                            for row in routing.get("balancers", [])]
    identity = [network.get("key"), network.get("path"), strategy, route_revisions(config), routing]
    return hashlib.sha256(json.dumps(identity, sort_keys=True, separators=(",", ":")).encode()).hexdigest()[:32]


def completed_auto_result(run):
    result = run.get("autoResult")
    if (run.get("error") or run_network(run)["key"] == "unknown"
            or run.get("source") not in ("leastping", "maxspeed")
            or not isinstance(result, dict) or not isinstance(result.get("scope"), str)
            or not isinstance(result.get("decisions"), dict) or not isinstance(result.get("probePlan"), dict)
            or not observation_time(result.get("finishedAt"))):
        return None
    return result


def latest_auto_result(history, network, config, strategy):
    scope = auto_result_scope(strategy, config, network)
    if scope is None:
        return None
    candidates = []
    for run in history.get("runs", []):
        if run_network(run)["key"] != network["key"]:
            continue
        report = completed_auto_result(run)
        if report and report["scope"] == scope:
            candidates.append(report)
    for day in history.get("daily", {}).values():
        report = day.get("networks", {}).get(network["key"], {}).get("autoResults", {}).get(scope)
        if isinstance(report, dict) and report.get("scope") == scope and observation_time(report.get("finishedAt")):
            candidates.append(report)
    return max(candidates, key=lambda item: observation_time(item["finishedAt"]), default=None)


def archive_run(summary, run):
    network = run_network(run)
    key = network["key"]
    if "unknownRuns" not in summary:
        summary["unknownRuns"] = summary.get("runs", 0)
        summary["unknownFailedRuns"] = summary.get("failedRuns", 0)
    summary["runs"] += 1
    summary["failedRuns"] += int(bool(run.get("error")))
    if key == "unknown":
        summary["unknownRuns"] += 1
        summary["unknownFailedRuns"] += int(bool(run.get("error")))
        target = summary
    else:
        target = summary.setdefault("networks", {}).setdefault(key, {"network": network, "runs": 0, "failedRuns": 0, "routes": {}})
        target["runs"] += 1
        target["failedRuns"] += int(bool(run.get("error")))
        report = completed_auto_result(run)
        if report:
            reports = target.setdefault("autoResults", {})
            previous = reports.get(report["scope"])
            if previous is None or observation_time(report["finishedAt"]) > observation_time(previous.get("finishedAt")):
                reports[report["scope"]] = report
    for sample in run["results"]:
        if not isinstance(sample, dict) or not isinstance(sample.get("endpoint"), str):
            continue
        tag, group = sample["endpoint"], sample.get("group") or "other"
        row = target["routes"].setdefault(group, {}).setdefault(tag, {
            "samples": 0, "succeeded": 0, "latencyMs": [0, 0], "speedMbps": [0, 0]})
        row["samples"] += 1
        row["succeeded"] += int(sample.get("reachable", sample.get("ok")) is True)
        for metric in ("latencyMs", "speedMbps"):
            val = sample.get(metric)
            if finite_positive(val):
                row[metric][0] += val
                row[metric][1] += 1
        # Store separate status counts and lossless compact observations in
        # each day's network/group/route partition (not a mean of means).
        obs = observation(sample, run)
        states = row.setdefault("speedStates", {})
        states[obs[5]] = states.get(obs[5], 0) + 1
        row.setdefault("observations", []).append(obs)


def known_networks(history, current=None):
    result = {"unknown": HISTORY_UNKNOWN}
    if current and current["key"] != "unknown":
        result[current["key"]] = current
    for run in history["runs"]:
        net = run_network(run)
        result[net["key"]] = net
    for day in history["daily"].values():
        for key, row in day.get("networks", {}).items():
            if isinstance(row.get("network"), dict):
                result[key] = row["network"]
    return list(result.values())


def daily_for_network(summary, network_key=None):
    if not summary:
        return None
    unknown = {"runs": summary.get("unknownRuns", summary.get("runs", 0)),
               "failedRuns": summary.get("unknownFailedRuns", summary.get("failedRuns", 0)),
               "routes": summary["routes"]}
    if network_key == "unknown":
        return unknown if unknown["runs"] else None
    if network_key:
        return summary.get("networks", {}).get(network_key)
    # Preserve the existing all-networks archive UI, but never use it to rank.
    result = {"runs": summary["runs"], "failedRuns": summary["failedRuns"], "routes": {}}
    for src in [unknown, *summary.get("networks", {}).values()]:
        for group, routes in src["routes"].items():
            for tag, row in routes.items():
                dst = result["routes"].setdefault(group, {}).setdefault(tag, {
                    "samples": 0, "succeeded": 0, "latencyMs": [0, 0], "speedMbps": [0, 0]})
                for k in ("samples", "succeeded"):
                    dst[k] += row[k]
                for k in ("latencyMs", "speedMbps"):
                    dst[k][0] += row[k][0]
                    dst[k][1] += row[k][1]
    return result


def route_history_stats(history, network_key, config, current_samples=(), now=None):
    if network_key == "unknown":
        return {}
    now = time.time() if now is None else now
    revisions = route_revisions(config)
    rows = {}
    def add(group, tag, obs):
        if (tag not in revisions or not isinstance(obs, (list, tuple)) or len(obs) != 10 or obs[8] != revisions[tag] or not obs[9]):
            return
        rows.setdefault((group, tag), []).append(obs)
    for day in history["daily"].values():
        network = day.get("networks", {}).get(network_key)
        if network:
            for group, routes in network["routes"].items():
                for tag, row in routes.items():
                    for obs in row.get("observations", ()):
                        add(group, tag, obs)
    for run in history["runs"]:
        if run_network(run)["key"] != network_key or run.get("error"):
            continue
        for sample in run["results"]:
            add(sample.get("group") or "other", sample.get("endpoint"), observation(sample, run))
    for sample in current_samples:
        tag = sample.get("endpoint")
        if tag in revisions:
            add(sample.get("group") or "other", tag, observation({**sample, "routeRevision": revisions[tag]}, {}))
    # The Rust planner owns the pure aggregation. Keep the Python implementation
    # as a compatibility oracle while older installed clients are upgraded.
    binary = bez_rust_binary()
    if binary is not None:
        payload = {"rows": [{"group": group, "endpoint": tag, "observations": observations}
                             for (group, tag), observations in rows.items()], "now": now}
        result = subprocess.run([str(binary), "route-observation-stats"], input=json.dumps(payload).encode(),
                                capture_output=True, timeout=3, check=False)
        if result.returncode == 0:
            value = json.loads(result.stdout)
            if isinstance(value, dict):
                return value
    return route_observation_stats(rows, now)

`;
