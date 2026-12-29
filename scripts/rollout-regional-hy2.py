#!/usr/bin/env python3
"""Owner-authorized FIN/VUSA switch using the existing regional-relay deployer.

Run as root on server100. Secrets and rollback snapshots remain under /var/backups.
prepare changes nothing live; apply validates first; rollback restores the snapshot.
"""
import argparse
import copy
import importlib.util
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("relay_host", ROOT / "scripts/regional-relay-host.py")
relay = importlib.util.module_from_spec(spec)
spec.loader.exec_module(relay)
original_run = relay.run


def operator_run(args, data=None, timeout=30):
    # The controller's operator SSH identity belongs to vpnuser, not root.
    if args[0] == "ssh":
        args = ["runuser", "-u", "vpnuser", "--", *args]
    return original_run(args, data, timeout)


relay.run = operator_run
SECURE = Path("/etc/vpn-panel/secure.json")
CANONICAL = Path("/etc/vpn-panel/xray-relay/config.json")
TARGETS = ["server-44", "haos"]


def save(path, obj):
    path.write_text(json.dumps(obj, indent=2) + "\n")
    path.chmod(0o600)


def fetch(host, command):
    return operator_run(["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=5", host, command], timeout=15)


def assets():
    return {name: (Path("/etc/vpn-panel/xray-geo") / name).read_bytes() for name in ["geoip.dat", "geosite.dat"]}


def install_file(source, target):
    previous = target.stat()
    temp = target.with_name(target.name + ".hy2-new")
    shutil.copyfile(source, temp)
    os.chown(temp, previous.st_uid, previous.st_gid)
    temp.chmod(previous.st_mode & 0o777)
    os.replace(temp, target)


def prepare(backup):
    backup.mkdir(mode=0o700, parents=True, exist_ok=False)
    shutil.copy2(SECURE, backup / "secure-before.json")
    shutil.copy2(CANONICAL, backup / "canonical-before.json")
    secure = json.loads(SECURE.read_text())
    private = secure["server_configs"].setdefault("regional-relays", {})
    # Reuse the retained identity; never generate a replacement during rollout.
    qa_reply = json.loads(relay.remote(relay.NODES["server-44"],
        "docker exec vpn-public-regional-relays xray api inbounduser --server=unix:/run/pilot-api/control.sock -tag=fi-helsinki-relay -email=pilot-s21-fi"))
    users = qa_reply.get("users", [])
    if len(users) != 1:
        raise RuntimeError("Expected exactly one retained FI QA user")
    # API encodes VLESS account as a JSON account object in the returned user.
    user = users[0]
    account = user.get("account", {})
    qa_id = account.get("id")
    if not qa_id:
        raise RuntimeError("QA API account shape unexpected; private reply withheld")
    private["fi_test_client"] = {"id": qa_id, "email": "pilot-s21-fi", "flow": account.get("flow", "xtls-rprx-vision")}
    for region, host, address, sni in [
        ("fi", "root@192.0.2.16", "192.0.2.16", "fi-vpn.example.com"),
        ("us", "vusa", "192.0.2.10", "vusa.example.com"),
    ]:
        remote = json.loads(fetch(host, "cat /etc/vpn-panel/hysteria2.json"))
        inbound = next(i for i in remote["inbounds"] if i["protocol"] == "hysteria")
        auth = inbound["settings"]["users"][0]["auth"]
        if not auth or inbound["port"] != 24443:
            raise RuntimeError("Existing HY2 endpoint incompatible")
        private.update({f"{region}_transport": "hysteria2", f"{region}_connect_address": address,
            f"{region}_hysteria_auth": auth, f"{region}_hysteria_port": 24443, f"{region}_hysteria_sni": sni})
    save(backup / "secure-candidate.json", secure)
    for target in TARGETS:
        node = relay.NODES[target]
        old = json.loads(relay.remote(node, "docker exec vpn-public-regional-relays cat /runtime/config.json"))
        fi = next(i for i in old["inbounds"] if i["tag"] == "fi-helsinki-relay")
        if not any(c["id"] == qa_id for c in fi["settings"]["clients"]):
            fi["settings"]["clients"].append(private["fi_test_client"])
        save(backup / f"runtime-before-{target}.json", old)
    env = {**os.environ, "VPN_PANEL_SECURE_CONFIG": str(backup / "secure-candidate.json")}
    result = subprocess.run(["bash", "-c", 'set -ea; source .env; export VPN_PANEL_SECURE_CONFIG="$1"; shift; exec "$@"',
        "relay-render", env["VPN_PANEL_SECURE_CONFIG"], env.get("BEZ_RELAYS_BIN", "/usr/local/lib/vpn-panel/bp-relays"), "write:xray-relay-config",
        str(backup / "canonical-generated.json"), "regional-relays"], cwd=ROOT, env=env, capture_output=True)
    if result.returncode:
        raise RuntimeError("Candidate generation failed; private diagnostics withheld")
    generated = json.loads((backup / "canonical-generated.json").read_text())
    old = json.loads(CANONICAL.read_text())
    candidate = copy.deepcopy(old)
    selected = [o for o in generated["outbounds"] if o["tag"] in ["to-fi-hysteria2", "to-us-hysteria2"]]
    assert len(selected) == 2
    candidate["outbounds"] = [o for o in old["outbounds"] if not o["tag"].startswith(("to-fi-", "to-us-"))] + selected
    for rule in candidate["routing"]["rules"]:
        tags = rule.get("inboundTag", [])
        if rule.get("network") == "tcp,udp" and any(t in tags for t in ["fi-helsinki-relay", "full-us-relay", "smart-us-relay"]):
            rule.pop("balancerTag", None)
            rule["outboundTag"] = "to-fi-hysteria2" if "fi-helsinki-relay" in tags else "to-us-hysteria2"
    candidate["routing"]["balancers"] = [b for b in old["routing"].get("balancers", []) if b["tag"] != "us-auto"]
    candidate["observatory"]["subjectSelector"] = [t for t in old["observatory"]["subjectSelector"] if not t.startswith("to-us-")]
    fi = next(i for i in candidate["inbounds"] if i["tag"] == "fi-helsinki-relay")
    if not any(c["id"] == qa_id for c in fi["settings"]["clients"]):
        fi["settings"]["clients"].append(private["fi_test_client"])
    save(backup / "canonical-candidate.json", candidate)
    print(json.dumps({"prepared": str(backup), "changed_hops": ["FIN", "VUSA"], "retained_qa": True}))


def switch(backup, rollback=False):
    if SECURE.is_symlink():
        raise SystemExit("Legacy writer disabled for linked secure config")
    state = backup / "installed-source-sha256.json"
    if rollback and state.exists():
        expected = json.loads(state.read_text())
        for path in [SECURE, CANONICAL]:
            if hashlib.sha256(path.read_bytes()).hexdigest() != expected[str(path)]:
                raise RuntimeError("Source changed since rollout; use scoped rollback, not an old whole-file snapshot")
    config_file = backup / ("canonical-before.json" if rollback else "canonical-candidate.json")
    data = assets()
    # install() validates the complete config with the pinned existing core before stopping any container.
    # Restore runtime snapshots on any installation failure, retaining the same QA user.
    changed = []
    try:
        for name in TARGETS:
            node = relay.NODES[name]
            config = json.loads((backup / f"runtime-before-{name}.json").read_text()) if rollback else relay.prepare(json.loads(config_file.read_text()), node)
            revision = relay.install(node, config, data)
            changed.append(name)
            print(json.dumps({"target": name, "revision": revision, "rollback": rollback}), flush=True)
        install_file(backup / ("secure-before.json" if rollback else "secure-candidate.json"), SECURE)
        install_file(config_file, CANONICAL)
        if not rollback:
            save(state, {str(p): hashlib.sha256(p.read_bytes()).hexdigest() for p in [SECURE, CANONICAL]})
    except BaseException:
        for name in reversed(changed):
            relay.install(relay.NODES[name], json.loads((backup / f"runtime-before-{name}.json").read_text()), data)
        raise


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("action", choices=["prepare", "apply", "rollback"])
    ap.add_argument("backup", type=Path)
    args = ap.parse_args()
    if os.geteuid() != 0:
        ap.error("root required for private config access")
    if args.action == "prepare":
        prepare(args.backup)
    else:
        switch(args.backup, args.action == "rollback")
