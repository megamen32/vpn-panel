#!/usr/bin/env python3
"""One-shot deployment adapter for Smart DNS/TLS over Tailscale subnet routes.

Only this adapter's nft table and explicitly added advertisements are owned.
The existing Smart edge, resolver, exit routes and LAN DNS pool are untouched.
"""
import argparse
import contextlib
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile

OWNER = "Bez Tailscale Smart"
TABLE = "bez_tailscale_smart"
SMART_PREFIXES = {"203.0.113.1/32", "198.18.0.0/15"}
TAILNET = ipaddress.ip_network("100.64.0.0/10")

def target(value):
    try:
        host, port = value.rsplit(":", 1)
        address = ipaddress.IPv4Address(host)
        port = int(port)
    except (ValueError, AttributeError) as error:
        raise ValueError("target must be literal IPv4:port") from error
    if not (address.is_private or address.is_loopback) or not 1 <= port <= 65535:
        raise ValueError("target must be a local/private IPv4 listener")
    return f"{address}:{port}"

def normalize_config(config):
    if not isinstance(config, dict):
        raise ValueError("gateway configuration must be an object")
    allowed = {"gateway", "dnsTarget", "tlsTarget", "prefixes", "expectedHostname"}
    if set(config) - allowed:
        raise ValueError("unknown gateway configuration fields")
    address = ipaddress.IPv4Address(config.get("gateway", ""))
    if address not in TAILNET:
        raise ValueError("gateway must be a Tailscale IPv4 address")
    prefixes = config.get("prefixes", ["203.0.113.1/32"])
    if not isinstance(prefixes, list) or not prefixes or any(p not in SMART_PREFIXES for p in prefixes):
        raise ValueError("only explicit Smart synthetic prefixes may be added")
    hostname = config.get("expectedHostname", "")
    if not isinstance(hostname, str) or not hostname or any(c.isspace() for c in hostname):
        raise ValueError("expectedHostname is required")
    return {"gateway": str(address), "dnsTarget": target(config.get("dnsTarget", "")),
            "tlsTarget": target(config.get("tlsTarget", "")), "prefixes": sorted(set(prefixes)),
            "expectedHostname": hostname}

def render_rules(config):
    destinations = ", ".join(config["prefixes"])
    return f"""table ip {TABLE} {{
comment "{OWNER}";
chain prerouting {{
type nat hook prerouting priority -110; policy accept;
iifname "tailscale0" ip daddr {config["gateway"]} udp dport 53 dnat to {config["dnsTarget"]}
iifname "tailscale0" ip daddr {config["gateway"]} tcp dport 53 dnat to {config["dnsTarget"]}
iifname "tailscale0" ip daddr {{ {destinations} }} tcp dport 443 dnat to {config["tlsTarget"]}
}}
chain forward {{
type filter hook forward priority -10; policy accept;
iifname "tailscale0" ip daddr {{ {destinations} }} reject
}}
}}
"""

def build_plan(config, prefs, status, hostname):
    config = normalize_config(config)
    if hostname != config["expectedHostname"]:
        raise ValueError("gateway host identity does not match expectedHostname")
    if status.get("BackendState") != "Running":
        raise ValueError("Tailscale must be authenticated and Running")
    self = status.get("Self") or {}
    if not self.get("ID") or config["gateway"] not in (self.get("TailscaleIPs") or []):
        raise ValueError("configured gateway is not this authenticated Tailscale device")
    previous = prefs.get("AdvertiseRoutes") or []
    if not isinstance(previous, list) or any(not isinstance(p, str) for p in previous):
        raise ValueError("invalid existing Tailscale advertisements")
    routes = list(previous)
    for prefix in config["prefixes"]:
        if prefix not in routes:
            routes.append(prefix)
    return {"config": config, "selfId": self["ID"], "previousRoutes": previous,
            "advertiseRoutes": routes, "rules": render_rules(config),
            "approvalRequired": "Approve the new Smart subnet routes in the existing Tailscale control plane.",
            "scope": "Tailnet DNS TCP/UDP53 and selected synthetic TLS TCP443; other synthetic traffic is rejected."}

def table_fingerprint(table):
    def scrub(value):
        if isinstance(value, dict):
            return {k: ({} if k == "counter" else scrub(v)) for k, v in value.items()
                    if k not in {"handle", "metainfo"}}
        if isinstance(value, list):
            return [scrub(v) for v in value if not (isinstance(v, dict) and "metainfo" in v)]
        return value
    return hashlib.sha256(json.dumps(scrub(table), sort_keys=True, separators=(",", ":")).encode()).hexdigest()

def same_routes(a, b):
    return sorted(a or []) == sorted(b or [])

def recovery_routes_match(observed, permitted):
    """Only the boot and restore pre-effect guard can select this worker."""
    engine = os.environ.get("BEZ_TAILSCALE_RECOVERY_ENGINE")
    if engine is None:
        return any(same_routes(observed, routes) for routes in permitted)
    if not os.path.isabs(engine):
        raise RuntimeError("Tailscale Rust recovery engine requires an absolute path")
    try:
        # Send only advertisements, never Tailscale status/identity or the nft table.
        payload = json.dumps({"observed": observed or [], "permitted": [item or [] for item in permitted]},
                             separators=(",", ":"), allow_nan=False).encode()
        if len(payload) > 65536:
            raise ValueError("route snapshot exceeds bound")
        result = subprocess.run([engine, "tailscale-recovery-routes", "--json"], input=payload,
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=3, check=True)
        if len(result.stdout) > 128:
            raise ValueError("invalid native response size")
        match = json.loads(result.stdout)
        if type(match) is not bool:
            raise ValueError("invalid native response")
        return match
    except (OSError, ValueError, RecursionError, subprocess.SubprocessError):
        raise RuntimeError("Tailscale Rust recovery engine unavailable") from None


def atomic_json(path, data):
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if path.is_symlink():
        raise RuntimeError("state path is a symlink")
    fd, temp = tempfile.mkstemp(prefix=".state-", dir=path.parent)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w") as file:
            json.dump(data, file, sort_keys=True, indent=2)
            file.write("\n")
            file.flush()
            os.fsync(file.fileno())
        os.replace(temp, path)
        directory = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)

class System:
    def run(self, args, stdin=None):
        result = subprocess.run(args, input=stdin, text=True, capture_output=True, timeout=20)
        if result.returncode:
            raise RuntimeError(f"{Path(args[0]).name} {args[1] if len(args)>1 else ''} failed with exit {result.returncode}")
        return result.stdout
    def status(self):
        return json.loads(self.run(["tailscale", "status", "--json"]))
    def prefs(self):
        return json.loads(self.run(["tailscale", "debug", "prefs"]))
    def hostname(self):
        return socket.gethostname()
    def preflight(self, config):
        if Path("/proc/sys/net/ipv4/ip_forward").read_text().strip() != "1":
            raise RuntimeError("IPv4 forwarding is disabled; enable through the owning host configuration first")
        addresses = json.loads(self.run(["ip", "-j", "-4", "address", "show"]))
        local_ips = {a["local"] for interface in addresses for a in interface.get("addr_info", []) if "local" in a}
        for value in (config["dnsTarget"], config["tlsTarget"]):
            address, port = value.rsplit(":", 1)
            if address not in local_ips:
                raise RuntimeError("Smart gateway listeners must belong to this host")
            if ipaddress.IPv4Address(address).is_loopback and Path("/proc/sys/net/ipv4/conf/tailscale0/route_localnet").read_text().strip() != "1":
                raise RuntimeError("loopback DNAT requires an existing explicit route_localnet host policy")
            with socket.create_connection((address, int(port)), timeout=3):
                pass
    def table_json(self):
        result = subprocess.run(["nft", "-j", "list", "table", "ip", TABLE],
                                capture_output=True, text=True, timeout=10)
        if result.returncode:
            if "No such file or directory" in result.stderr:
                return None
            raise RuntimeError("cannot inspect owned nft table; root privileges are required")
        return json.loads(result.stdout)
    def validate_rules(self, rules):
        self.run(["nft", "--check", "-f", "-"], rules)
    def install_rules(self, rules):
        self.run(["nft", "-f", "-"], rules)
    def remove_rules(self):
        self.run(["nft", "delete", "table", "ip", TABLE])
    def advertise(self, routes):
        self.run(["tailscale", "set", "--advertise-routes=" + ",".join(routes)])

class Gateway:
    def __init__(self, state_dir, system=None):
        self.state_dir = Path(state_dir)
        self.path = self.state_dir / "state.json"
        self.system = system or System()
    def read(self):
        if not self.path.exists():
            return None
        if self.path.is_symlink():
            raise RuntimeError("state path is a symlink")
        state = json.loads(self.path.read_text())
        if state.get("schema") != 1:
            raise RuntimeError("unsupported Smart gateway state")
        normalize_config(state["config"])
        return state
    def save(self, state):
        atomic_json(self.path, state)
    def plan(self, config):
        return build_plan(config, self.system.prefs(), self.system.status(), self.system.hostname())
    def status(self):
        state = self.read()
        table = self.system.table_json()
        prefs = self.system.prefs()
        return {"active": bool(state and state["phase"] == "active" and table is not None
                               and table_fingerprint(table) == state.get("tableFingerprint")
                               and same_routes(prefs.get("AdvertiseRoutes"), state["appliedRoutes"])),
                "advertiseRoutes": prefs.get("AdvertiseRoutes") or [],
                "configured": bool(state), "runtimeTablePresent": table is not None,
                "phase": state.get("phase") if state else None}
    def apply(self, config):
        plan = self.plan(config)
        state = self.read()
        table = self.system.table_json()
        if state:
            self._assert_identity(state)
            if state["config"] != plan["config"] or state["phase"] != "active":
                raise RuntimeError("another or interrupted Smart gateway transaction exists; restore it first")
            self._assert_current(state, table)
            return {"applied": True, "changed": False, "plan": plan}
        if table is not None:
            raise RuntimeError("unowned Smart nft table already exists; preserve it")
        self.system.preflight(plan["config"])
        self.system.validate_rules(plan["rules"])
        state = {"schema": 1, "phase": "prepared", "config": plan["config"], "selfId": plan["selfId"],
                 "previousRoutes": plan["previousRoutes"], "appliedRoutes": plan["advertiseRoutes"],
                 "tableFingerprint": None}
        self.save(state)
        try:
            # Compare immediately before changing shared state.
            if not same_routes(self.system.prefs().get("AdvertiseRoutes"), state["previousRoutes"]):
                raise RuntimeError("Tailscale advertisements changed during preflight")
            if self.system.table_json() is not None:
                raise RuntimeError("Smart nft table appeared during preflight")
            self.system.install_rules(plan["rules"])
            table = self.system.table_json()
            if table is None:
                raise RuntimeError("nft did not install the Smart table")
            state["tableFingerprint"] = table_fingerprint(table)
            state["phase"] = "table-installed"
            self.save(state)
            self.system.advertise(state["appliedRoutes"])
            if not same_routes(self.system.prefs().get("AdvertiseRoutes"), state["appliedRoutes"]):
                raise RuntimeError("Tailscale did not retain the expected advertisements")
            state["phase"] = "active"
            self.save(state)
        except Exception as error:
            try:
                self.restore()
            except Exception as rollback:
                raise RuntimeError(f"{error}; restore requires reconciliation: {rollback}") from error
            raise RuntimeError(f"{error}; owned changes rolled back") from error
        return {"applied": True, "changed": True, "plan": plan,
                "routeApproval": "advertised; control-plane approval and a real client canary remain required"}
    def _assert_identity(self, state):
        status = self.system.status()
        self_id = (status.get("Self") or {}).get("ID")
        if self_id != state["selfId"] or self.system.hostname() != state["config"]["expectedHostname"]:
            raise RuntimeError("gateway device identity changed")
    def _assert_current(self, state, table, *, recovery=False):
        routes = self.system.prefs().get("AdvertiseRoutes") or []
        matches = (recovery_routes_match(routes, [state["appliedRoutes"]]) if recovery
                   else same_routes(routes, state["appliedRoutes"]))
        if not matches:
            raise RuntimeError("Tailscale advertisements changed after Smart activation")
        if table is None or table_fingerprint(table) != state.get("tableFingerprint"):
            raise RuntimeError("owned nft table is absent or changed")
    def restore(self):
        state = self.read()
        if not state:
            return {"restored": True, "changed": False}
        self._assert_identity(state)
        current_routes = self.system.prefs().get("AdvertiseRoutes") or []
        allowed_routes = [state["appliedRoutes"]]
        if state["phase"] != "active":
            allowed_routes.append(state["previousRoutes"])
        if not recovery_routes_match(current_routes, allowed_routes):
            raise RuntimeError("Tailscale advertisements changed; refusing stale restore")
        table = self.system.table_json()
        if table is not None and table_fingerprint(table) != state.get("tableFingerprint"):
            raise RuntimeError("owned nft table changed; refusing stale restore")
        # Withdraw only our advertisements before removing the gateway data path.
        if not recovery_routes_match(current_routes, [state["previousRoutes"]]):
            self.system.advertise(state["previousRoutes"])
        if table is not None:
            self.system.remove_rules()
        self.path.unlink()
        return {"restored": True, "changed": True}
    def ensure_runtime(self):
        state = self.read()
        if not state or state["phase"] != "active":
            raise RuntimeError("no completed Smart gateway configuration to restore at boot")
        self._assert_identity(state)
        if not recovery_routes_match(self.system.prefs().get("AdvertiseRoutes"), [state["appliedRoutes"]]):
            raise RuntimeError("Tailscale advertisements changed; refusing boot reconciliation")
        table = self.system.table_json()
        if table is not None:
            self._assert_current(state, table, recovery=True)
            return {"restoredRuntime": False}
        rules = render_rules(state["config"])
        self.system.preflight(state["config"])
        self.system.validate_rules(rules)
        self.system.install_rules(rules)
        table = self.system.table_json()
        if table is None or table_fingerprint(table) != state["tableFingerprint"]:
            raise RuntimeError("boot runtime differs from the accepted Smart gateway rules")
        return {"restoredRuntime": True}

@contextlib.contextmanager
def lock(state_dir):
    state_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    path = state_dir / "lock"
    if path.is_symlink():
        raise RuntimeError("lock path is a symlink")
    with open(path, "a+") as file:
        os.chmod(path, 0o600)
        fcntl.flock(file, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    for name in ("status", "plan", "apply", "restore", "ensure-runtime"):
        mode.add_argument("--" + name, action="store_true")
    parser.add_argument("--config", type=Path)
    parser.add_argument("--state-dir", type=Path, default=Path("/etc/vpn-panel/tailscale-smart"))
    args = parser.parse_args()
    if sys.platform != "linux":
        raise RuntimeError("the Smart gateway adapter requires Linux")
    manager = Gateway(args.state_dir)
    if args.status:
        result = manager.status()
    elif args.plan:
        if not args.config:
            parser.error("--plan requires --config")
        result = manager.plan(json.loads(args.config.read_text()))
    else:
        if os.geteuid() != 0:
            raise RuntimeError("gateway changes require root")
        with lock(args.state_dir):
            if args.apply:
                if not args.config:
                    parser.error("--apply requires --config")
                result = manager.apply(json.loads(args.config.read_text()))
            elif args.restore:
                result = manager.restore()
            else:
                result = manager.ensure_runtime()
    print(json.dumps(result, indent=2, sort_keys=True))

if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        print(json.dumps({"error": str(error)}), file=sys.stderr)
        sys.exit(1)
