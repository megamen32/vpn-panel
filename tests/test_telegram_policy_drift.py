#!/usr/bin/env python3
"""Exercise policy repair without touching the host network."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
ROUTER = ROOT / "deploy/router/telegram-transparent-lane.sh"
EDGE = ROOT / "deploy/haos/transparent-smart-edge-addon/rootfs/usr/bin"
CATALOG = json.loads((ROOT / "deploy/server-88/telegram-transparent-lane.json").read_text())["ipSet"]
EXPECTED = CATALOG["ipv4"] + [x["cidr"] for x in CATALOG["lanObservedIpv4"]]
EXTRA = "198.51.100.8/32"

MOCK = r'''#!/usr/bin/env python3
import json, os, sys
from pathlib import Path
p = Path(os.environ["MOCK_STATE"])
s = json.loads(p.read_text())
tool, args = Path(sys.argv[0]).name, sys.argv[1:]
s["calls"].append([tool] + args)
def run():
    if tool == "nc": return 0
    if tool == "ipset":
        if args[0] == "save":
            print("create telegram_v4 hash:net family inet")
            for net in s["members"]: print("add telegram_v4 " + net.removesuffix("/32"))
        elif args[0] == "add" and args[1] == "telegram_v4":
            if args[2] not in s["members"]: s["members"].append(args[2])
        return 0
    if tool == "iptables":
        if "-D" in args: return 1
        if "-C" in args: return 0 if s["mark"] else 1
        if "-A" in args: s["mark"] = True
        return 0
    if tool == "ip":
        if args[:2] == ["rule", "show"]:
            if s["rule"]: print("1000:\tfrom all fwmark 0x1/0xff lookup 100")
        elif args[:2] == ["rule", "add"]: s["rule"] = True
        elif args[:2] == ["route", "show"]: print("\n".join(s["routes"]))
        elif args[:2] == ["route", "replace"]:
            if args[2] == "default":
                s["routes"] = [x for x in s["routes"] if not x.startswith("default ")]
                s["routes"].append("default via 10.77.0.12 dev br-lan")
            else:
                s["routes"] = [x for x in s["routes"] if not x.startswith("10.77.0.0/24 ")]
                s["routes"].append("10.77.0.0/24 dev br-lan scope link")
        return 0
    raise RuntimeError([tool, args])
status = run()
p.write_text(json.dumps(s))
sys.exit(status)
'''

class RouterPolicyTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)
        mock = self.directory / "mock.py"
        mock.write_text(MOCK)
        mock.chmod(0o755)
        for name in ("nc", "ipset", "iptables", "ip"):
            (self.directory / name).symlink_to(mock)
        self.path = self.directory / "state.json"
        self.state = {
            "members": EXPECTED + [EXTRA], "mark": True, "rule": True,
            "routes": ["default via 10.77.0.12 dev br-lan", "10.77.0.0/24 dev br-lan scope link"],
            "calls": [],
        }

    def cycle(self):
        self.path.write_text(json.dumps(self.state))
        result = subprocess.run(
            ["sh", str(ROUTER), "--watchdog-once"],
            env={**os.environ, "PATH": str(self.directory) + ":" + os.environ["PATH"], "MOCK_STATE": str(self.path),
                 "TELEGRAM_TPROXY_STATE_DIR": str(self.directory / "planner")},
            text=True, capture_output=True, timeout=10,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.state = json.loads(self.path.read_text())
        self.assertEqual(sum(call[:2] == ["ipset", "save"] for call in self.state["calls"]), 1)

    def test_missing_host_is_restored_and_other_runtime_addresses_survive(self):
        self.state["members"].remove("194.221.250.50/32")
        self.cycle()
        self.assertTrue(set(EXPECTED + [EXTRA]).issubset(self.state["members"]))

    def test_complete_policy_is_not_reapplied(self):
        self.cycle()
        self.assertFalse(any(call[:2] == ["ipset", "add"] for call in self.state["calls"]))
        self.assertFalse(any(call[:2] == ["ip", "route"] and "replace" in call for call in self.state["calls"]))

    def test_missing_marked_route_is_repaired(self):
        self.state["rule"] = False
        self.state["routes"] = ["default via 10.77.0.41 dev br-lan"]
        self.cycle()
        self.assertTrue(self.state["rule"])
        self.assertIn("default via 10.77.0.12 dev br-lan", self.state["routes"])
        self.assertIn("10.77.0.0/24 dev br-lan scope link", self.state["routes"])


NETNS_TEST = r'''
import ipaddress, json, os, subprocess, sys
policy, watchdog = sys.argv[1:]
def run(*args, status=0):
    p = subprocess.run(args, text=True, capture_output=True, timeout=15)
    assert p.returncode == status, (args, p.returncode, p.stdout, p.stderr)
    return p.stdout
def present(expected=True):
    p = subprocess.run(["bash", policy, "12555", "--present"], text=True, capture_output=True)
    assert (p.returncode == 0) == expected, p.stdout + p.stderr
def snapshot():
    return run("nft", "-j", "list", "table", "inet", "telegram_transparent")
def heal():
    p = subprocess.run(["bash", watchdog, "12555", "--once"], env={**os.environ, "POLICY_BIN": policy}, text=True, capture_output=True)
    assert p.returncode == 0, p.stdout + p.stderr
    present()
run("bash", policy, "12555", "--check")
run("bash", policy, "12555", "--apply")
present()
run("nft", "add", "element", "inet", "telegram_transparent", "telegram_v4", "{ 198.51.100.8 }")
for host in ["194.221.250.50", "95.161.64.100"]:
    run("nft", "delete", "element", "inet", "telegram_transparent", "telegram_v4", "{ " + host + " }")
    present(False)
    heal()
    assert "198.51.100.8" in snapshot(), "repair removed an unrelated runtime address"
before = snapshot()
heal()
assert snapshot() == before, "healthy watchdog reinstalled the policy"
run("bash", policy, "12555", "--check")
assert snapshot() == before, "--check mutated policy"
run("ip", "rule", "del", "priority", "1000", "fwmark", "0x1/0xff", "table", "100")
present(False)
heal()
run("ip", "route", "flush", "table", "100")
present(False)
heal()
run("nft", "flush", "chain", "inet", "telegram_transparent", "prerouting")
present(False)
heal()
run("bash", policy, "12555", "--apply")
items = json.loads(snapshot())["nftables"]
assert sum("rule" in item for item in items) == 1, "apply duplicated the TPROXY rule"
assert "198.51.100.8" in snapshot()
print("HAOS: empty boot, each missing /32, routing drift, healthy no-op, atomic reapply and extra-address preservation passed")
'''

class HaosPolicyTest(unittest.TestCase):
    def test_real_nft_and_ip_in_isolated_user_network_namespace(self):
        if not all(shutil.which(x) for x in ("unshare", "nft", "ip")):
            self.skipTest("unshare/nft/ip are not installed")
        probe = subprocess.run(["unshare", "--user", "--map-root-user", "--net", "true"], capture_output=True)
        if probe.returncode:
            self.skipTest("unprivileged network namespaces are unavailable")
        with tempfile.TemporaryDirectory(prefix="telegram-policy-netns-") as temporary:
            directory = Path(temporary)
            date = directory / "date"
            # Each changed policy is a new observation, not a same-second replay.
            date.write_text('''#!/usr/bin/env python3
import os, pathlib, sys
if sys.argv[1:] != ['+%s']:
 os.execv('/bin/date', ['date', *sys.argv[1:]])
clock = pathlib.Path(os.environ['TELEGRAM_TEST_CLOCK'])
now = int(clock.read_text()) if clock.exists() else 1800000000
clock.write_text(str(now + 10))
print(now)
''')
            date.chmod(0o700)
            result = subprocess.run(
                ["unshare", "--user", "--map-root-user", "--net", "python3", "-", str(EDGE / "telegram-tproxy-policy.sh"), str(EDGE / "telegram-tproxy-watchdog.sh")],
                input=NETNS_TEST, text=True, capture_output=True, timeout=120,
                env={**os.environ, "PATH": str(directory) + ":" + os.environ["PATH"],
                     "TELEGRAM_TEST_CLOCK": str(directory / "clock"),
                     "TELEGRAM_TPROXY_PLAN_STATE": str(directory / "planner.json")},
            )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        print(result.stdout.strip())

if __name__ == "__main__":
    unittest.main()
