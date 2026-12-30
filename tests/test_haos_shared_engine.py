"""Real shared Rust plans with owned HAOS/router I/O command fixtures."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
HELPER = ROOT / "deploy/shared/bez-plan-adapter.sh"
APP = ROOT / "deploy/haos/transparent-smart-edge-addon/rootfs/usr/bin"
OUTER = ROOT / "scripts/telegram-lane-self-heal.sh"

# These commands expose measurements and record effects, never choose a route.
# Every plan is made by the unmodified executable supplied in BEZ_PLAN_BIN.
COMMAND = r'''#!/usr/bin/env python3
import json, os, pathlib, sys
name = pathlib.Path(sys.argv[0]).name
args = sys.argv[1:]
root = pathlib.Path(os.environ["FIXTURE_ROOT"])
facts = json.loads((root / "facts.json").read_text())
def record(kind, target=None):
    with (root / "effects.jsonl").open("a") as out:
        out.write(json.dumps({"kind":kind,"target":target}) + "\n")
def reserved(path):
    value = json.loads(path.read_text())
    if not isinstance(value, dict): raise RuntimeError("effect without state reservation")
    return value
if name == "date":
    print(facts["now"] if args == ["+%s"] else "fixture-time")
elif name == "sleep":
    if args != ["25"]: os.execv("/bin/sleep", ["sleep", *args])
elif name == "timeout":
    command = args[1:]
    if command[:2] == ["bash", "-c"] and "/dev/tcp/" in command[-1]: sys.exit(1)
    os.execvp(command[0], command)
elif name == "ssh":
    command = args[-1]
    if "if docker inspect" in command: sys.exit(facts.get("local_rc", 0))
    if "docker update" in command: record("budget")
    elif "ha apps restart" in command:
        state = reserved(root / "outer-state/planner.json")
        if state["last_attempt_ms"] != facts["now"] * 1000:
            raise RuntimeError("restart before current cooldown reservation")
        record("restart")
    elif "@@SET@@" in command: print("@@SET@@\n@@ADDR@@")
    else: raise RuntimeError("unexpected SSH fixture operation")
elif name == "dig":
    if facts.get("dns_ok", True): print(";; ->>HEADER<<- opcode: QUERY, status: SERVFAIL")
    else: sys.exit(9)
elif name == "policy":
    if "--present" in args: sys.exit(facts.get("policy_rc", 0))
    if "--apply" in args:
        reserved(root / "tproxy-state.json")
        record("policy-apply")
    else: raise RuntimeError("unexpected policy operation")
elif name in ("curl", "route-probe"):
    selected_file = root / "selected.json"
    selected = json.loads(selected_file.read_text())
    url = args[-1]
    if name == "curl" and "/proxies/" in url:
        group = url.rsplit("/",1)[1]
        if "-X" in args:
            target = json.loads(args[args.index("-d") + 1])["name"]
            state_name = "telegram-state.json" if group == "telegram-route" else "regional-state.json"
            reserved(root / (state_name + ".bez-plan-2.json"))
            selected[group] = target
            selected_file.write_text(json.dumps(selected))
            record("select:" + group, target)
        else: print(json.dumps({"now": selected[group]}))
    else:
        flag = "-proxy" if name == "route-probe" else "-x"
        port = args[args.index(flag) + 1].rsplit(":",1)[1]
        row = facts["ports"][port]
        if name == "route-probe":
            print("unknown" if row["ok"] is None else "ok " + str(row["seconds"]) if row["ok"] else "err")
        elif row["ok"] is None: print("503 0")
        elif row["ok"]:
            if row.get("country", "FI"): print("fl=1\nloc=" + row.get("country", "FI") + "\nwarp=off")
            print("200 " + str(row["seconds"]))
        else: print("000 0"); sys.exit(28)
else: raise RuntimeError("unexpected fixture command")
'''

PROTOCOL = r'''import json, os, pathlib, sys
root = pathlib.Path(os.environ["FIXTURE_ROOT"])
facts = json.loads((root / "facts.json").read_text())
if "--output" in sys.argv:
    pathlib.Path(sys.argv[sys.argv.index("--output")+1]).write_text('{"fixture":true}')
sys.exit(facts.get("protocol_rc", 0))
'''


class HaosEngineFixture(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.engine = os.environ.get("BEZ_PLAN_BIN", "")
        if not cls.engine or not os.access(cls.engine, os.X_OK):
            raise RuntimeError("BEZ_PLAN_BIN must identify the built real Rust bez-plan executable")

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.bin = self.root / "bin"
        self.bin.mkdir()
        command = self.bin / "command"
        command.write_text(COMMAND)
        command.chmod(0o700)
        for name in ("date", "sleep", "timeout", "ssh", "dig", "policy", "curl", "route-probe"):
            (self.bin / name).symlink_to(command)
        self.protocol = self.root / "protocol.py"
        self.protocol.write_text(PROTOCOL)
        (self.root / "selected.json").write_text(json.dumps({"ai-route": "de-regional", "telegram-route": "de-regional"}))
        (self.root / "runtime.json").write_text("")
        self.facts = {"now": 2_000_000_000, "local_rc": 0, "policy_rc": 0, "protocol_rc": 0,
                      "ports": {"3128": {"ok": True, "seconds": .1}, "3126": {"ok": True, "seconds": .13}}}
        self.env = dict(os.environ, PATH=str(self.bin) + ":" + os.environ["PATH"],
            FIXTURE_ROOT=str(self.root), BEZ_PLAN_BIN=self.engine, BEZ_PLAN_ADAPTER=str(HELPER),
            POLICY_BIN=str(self.bin / "policy"), TELEGRAM_TPROXY_PLAN_STATE=str(self.root / "tproxy-state.json"),
            TELEGRAM_LANE_STATE_DIR=str(self.root / "outer-state"), TELEGRAM_MTPROTO_HELPER=str(self.protocol),
            TELEGRAM_LANE_PROBE_IPS="149.154.167.51", TELEGRAM_LANE_PROBE_ATTEMPTS="1",
            ROUTE_HEALTH_STATE=str(self.root / "regional-state.json"),
            ROUTE_HEALTH_TELEGRAM_STATE=str(self.root / "telegram-state.json"),
            ROUTE_HEALTH_OPENAI_CONFIG=str(self.root / "runtime.json"),
            ROUTE_HEALTH_LANES="de-regional:3128 fi-regional:3126", ROUTE_HEALTH_ONCE="true",
            ROUTE_HEALTH_AI_ENABLED="true", ROUTE_HEALTH_TELEGRAM_ENABLED="true",
            ROUTE_HEALTH_TELEGRAM_PROBE=str(self.bin / "route-probe"), CURL_BIN=str(self.bin / "curl"))

    def tearDown(self):
        self.temp.cleanup()

    def invoke(self, script, *args):
        (self.root / "facts.json").write_text(json.dumps(self.facts))
        result = subprocess.run(["bash", str(script), *args], env=self.env,
                                text=True, capture_output=True, timeout=9)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.facts["now"] += 1
        return result

    def effects(self, kind):
        path = self.root / "effects.jsonl"
        return [row for line in path.read_text().splitlines() if (row := json.loads(line))["kind"] == kind] if path.exists() else []

    def test_regional_and_telegram_failover_then_external_outage_hold(self):
        self.invoke(APP / "route-health.sh")
        self.facts["ports"]["3128"]["ok"] = False
        self.invoke(APP / "route-health.sh")
        self.assertEqual([x["target"] for x in self.effects("select:ai-route")], ["fi-regional"])
        self.assertEqual([x["target"] for x in self.effects("select:telegram-route")], ["fi-regional"])
        self.facts["ports"]["3126"]["ok"] = False
        self.invoke(APP / "route-health.sh")
        self.assertEqual(len(self.effects("select:telegram-route")), 1)
        self.assertEqual(json.loads((self.root / "selected.json").read_text())["telegram-route"], "fi-regional")
        self.assertEqual(self.effects("restart"), [])

    def test_tproxy_measured_missing_policy_repairs_but_unknown_holds(self):
        self.facts["policy_rc"] = 1
        self.invoke(APP / "telegram-tproxy-watchdog.sh", "12555", "--once")
        self.assertEqual(len(self.effects("policy-apply")), 1)
        self.facts["policy_rc"] = 2
        self.invoke(APP / "telegram-tproxy-watchdog.sh", "12555", "--once")
        self.assertEqual(len(self.effects("policy-apply")), 1)

    def test_regional_improvement_requires_second_round(self):
        self.facts["ports"]["3128"]["seconds"] = .29
        self.facts["ports"]["3126"]["seconds"] = .1
        self.invoke(APP / "route-health.sh")
        self.invoke(APP / "route-health.sh")
        self.assertEqual(self.effects("select:ai-route"), [])
        self.facts["ports"]["3128"]["seconds"] = .6
        self.facts["ports"]["3126"]["seconds"] = .1
        self.invoke(APP / "route-health.sh")
        self.assertEqual(self.effects("select:ai-route"), [])
        self.invoke(APP / "route-health.sh")
        self.assertEqual([x["target"] for x in self.effects("select:ai-route")], ["fi-regional"])
        self.assertEqual([x["target"] for x in self.effects("select:telegram-route")], ["fi-regional"])

    def test_ai_route_leaves_a_denied_country_and_blocks_without_an_admitted_one(self):
        self.facts["ports"]["3128"]["country"] = "RU"
        self.invoke(APP / "route-health.sh")
        self.assertEqual([x["target"] for x in self.effects("select:ai-route")], ["fi-regional"])
        self.assertEqual(self.effects("select:telegram-route"), [])
        self.facts["ports"]["3126"]["country"] = "RU"
        self.invoke(APP / "route-health.sh")
        self.assertEqual(self.effects("select:ai-route")[-1]["target"], "ai-blocked")
        self.facts["ports"]["3128"]["country"] = "DE"
        self.invoke(APP / "route-health.sh")
        self.assertEqual([x["target"] for x in self.effects("select:ai-route")],
                         ["fi-regional", "ai-blocked", "de-regional"])

    def test_ai_route_opens_only_after_a_country_was_seen(self):
        selected = self.root / "selected.json"
        selected.write_text(json.dumps({"ai-route": "ai-blocked", "telegram-route": "de-regional"}))
        for port in ("3126", "3128"): self.facts["ports"][port]["country"] = ""
        self.invoke(APP / "route-health.sh")
        self.assertEqual(self.effects("select:ai-route"), [])
        self.facts["ports"]["3126"]["country"] = "FI"
        self.invoke(APP / "route-health.sh")
        self.assertEqual([x["target"] for x in self.effects("select:ai-route")], ["fi-regional"])

    def test_tproxy_state_failure_and_unavailable_engine_keep_loop_successful(self):
        self.facts["policy_rc"] = 1
        (self.root / "tproxy-state.json").mkdir()
        self.invoke(APP / "telegram-tproxy-watchdog.sh", "12555", "--once")
        self.assertEqual(self.effects("policy-apply"), [])
        (self.root / "tproxy-state.json").rmdir()
        self.env["BEZ_PLAN_BIN"] = str(self.root / "missing-engine")
        self.invoke(APP / "telegram-tproxy-watchdog.sh", "12555", "--once")
        self.assertEqual(self.effects("policy-apply"), [])

    def test_outer_two_measured_failures_restart_once_with_durable_cooldown(self):
        self.facts["local_rc"] = 10
        self.invoke(OUTER, "--once")
        self.assertEqual(self.effects("restart"), [])
        self.invoke(OUTER, "--once")
        self.assertEqual(len(self.effects("restart")), 1)
        self.invoke(OUTER, "--once")
        self.assertEqual(len(self.effects("restart")), 1)

    def test_outer_management_unknown_breaks_consecutive_local_failure(self):
        for value in (10, 255, 10):
            self.facts["local_rc"] = value
            self.invoke(OUTER, "--once")
        self.assertEqual(self.effects("restart"), [])
        self.invoke(OUTER, "--once")
        self.assertEqual(len(self.effects("restart")), 1)

    def test_outer_upstream_only_failure_preserves_local_stack(self):
        self.facts["protocol_rc"] = 1
        self.invoke(OUTER, "--once")
        self.invoke(OUTER, "--once")
        self.assertEqual(self.effects("restart"), [])
        self.assertEqual(json.loads((self.root / "outer-state/planner.json").read_text())["local_failures"], 0)

    def test_outer_legacy_cooldown_is_imported_without_gap(self):
        state = self.root / "outer-state"
        state.mkdir()
        (state / "consecutive-failures").write_text("5\n")
        (state / "last-action").write_text(str(self.facts["now"] - 10) + "\n")
        self.facts["local_rc"] = 10
        self.invoke(OUTER, "--once")
        self.assertEqual(self.effects("restart"), [])
        self.assertEqual(json.loads((state / "planner.json").read_text())["last_attempt_ms"], (self.facts["now"] - 11) * 1000)

    def test_outer_dry_run_does_not_create_production_state_or_lock(self):
        self.facts["local_rc"] = 10
        self.env["TELEGRAM_LANE_FAILURES_BEFORE_ACTION"] = "1"
        self.invoke(OUTER, "--once", "--dry-run")
        self.assertEqual(self.effects("restart"), [])
        self.assertEqual(self.effects("budget"), [])
        self.assertFalse((self.root / "outer-state").exists())


if __name__ == "__main__":
    unittest.main()
