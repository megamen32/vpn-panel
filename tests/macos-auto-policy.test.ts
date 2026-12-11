import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import test from "node:test";
import { macosBezWebUiPython } from "../src/macos-installer.js";

const fixture = String.raw`
import sys
REAL_HISTORY_STATS = route_history_stats
REAL_HISTORY_PROPOSAL = history_proposal
REAL_REQUIRE_GENERATION = require_auto_generation
test_tmp = tempfile.TemporaryDirectory()
APP_DIR = Path(test_tmp.name)
AUTO_SPEED_BUDGET = APP_DIR / "budget.json"
CONFIG_PATH = APP_DIR / "config.json"
CONFIG = {"outbounds": [{"tag": tag, "protocol": "vless"} for tag in ("a", "b", "c", "d", "e", "f")],
          "routing": {"balancers": [{"tag": "g", "selector": ["a", "b", "c"], "fallbackTag": "a"}]}}
GEN = (("auto", "auto-maxspeed"), json.dumps(CONFIG).encode(), {"key": "A"})
auto_generation = lambda: GEN
auto_control_generation = lambda: GEN[:2]
is_running = lambda: True
auto_heal_settings = lambda: {"enabled": True, "intervalSeconds": 300, "speedLimitMiBPerHour": 0}
require_auto_generation = lambda generation: None
load_diagnostics_history = lambda: {"runs": [], "daily": {}}
route_history_stats = lambda *args, **kwargs: {}
append_auto_heal_log = lambda *args: None
save_auto_heal_state = lambda: None
report_auto_samples = lambda *args: None
def sample(tag, group="g", reachable=True):
    return {"endpoint": tag, "group": group, "reachable": reachable, "latencyMs": 100 if reachable else None,
            "checkedAt": utc_now(), "speedMbps": None}
`;

function check(code: string) {
  const result = spawnSync("python3", ["-c", 'import sys; g={"__name__":"bez_test"}; exec(sys.stdin.read(), g)'], {
    input: macosBezWebUiPython(JSON.stringify("https://candidate.invalid"), JSON.stringify("placeholder")) + "\n" + fixture + code,
    encoding: "utf8",
    timeout: 30000,
  });
  assert.equal(result.status, 0, result.stderr || result.stdout);
}

test("automatic speed plan is bounded, reachable, scoped to active groups, and deduplicates shared routes", () => check(String.raw`
by_group = {"g": [sample(tag) for tag in "abcde"] + [sample("dead", reachable=False)],
            "h": [sample(tag, "h") for tag in "abf"], "other": [sample("outside", "other")]}
recent = {"g": {"b": {"speed": {"score": 90}, "lastSpeedAttempt": 100}, "c": {"lastSpeedAttempt": 0},
                   "d": {"lastSpeedAttempt": 10}, "e": {"lastSpeedAttempt": 20}}}
plans, order = adaptive_speed_plan(by_group, {"g": "a", "h": "a"}, {}, recent, {})
assert len(plans["g"]) == 3 and "other" not in plans
assert [(item["endpoint"], item["role"]) for item in plans["g"]] == [("a", "active"), ("b", "challenger"), ("c", "explore")]
tags = [slot[2] for slot in order]
assert len(tags) == len(set(tags)) and not set(tags) & {"outside", "dead", "d", "e"}
plans, _ = adaptive_speed_plan(by_group, {"g": "a"}, {"g": "d"}, recent, {})
assert plans["g"][1] == {"endpoint": "d", "role": "challenger"}
plans, _ = adaptive_speed_plan(by_group, {"g": "a"}, {}, recent, {"c": 1000})
assert plans["g"][-1]["endpoint"] == "d"
`));

test("small hourly budgets rotate actual admitted slots and skipped probes are neutral", () => check(String.raw`
auto = EndpointAuto()
auto.probes.ports = {tag: index for index, tag in enumerate("abcdef", 1)}
current = {"g": "a", "h": "d"}
policies = {"g": {}, "h": {}}
allowance = [0]
calls = []
def budget():
    if allowance[0]:
        allowance[0] -= 1
        return True
    return False
auto_budget_slot = budget
stream_speed = lambda port, size: (calls.append(port) or 20, size)
def run():
    rows = {"g": [sample(tag) for tag in "abc"], "h": [sample(tag, "h") for tag in "def"],
            "other": [sample("outside", "other")]}
    auto.speed_samples(rows, current, GEN, policies)
    assert rows["other"][0]["speedStatus"] == "deferred"
    assert all(s["speedStatus"] != "failed" for group in rows.values() for s in group)
    return rows
for _ in range(6):
    allowance[0] = 1
    run()
    cursor = auto.speed_cursor
    run()
    run()
    assert cursor == auto.speed_cursor
assert set(calls) == set(range(1, 7)), calls
assert auto.probe_plan["selected"] == 6 and auto.probe_plan["budgetBlocked"] == 6
`));

test("speed probe guard prevents concurrent processes from measuring the same access link", () => check(String.raw`
with speed_probe_guard():
    child = subprocess.run([sys.executable, "-c",
        "import fcntl,sys; f=open(sys.argv[1],'a'); " +
        "\ntry: fcntl.flock(f.fileno(),fcntl.LOCK_EX|fcntl.LOCK_NB)\nexcept BlockingIOError: sys.exit(0)\nelse: sys.exit(1)",
        str(APP_DIR / "speed-probe.lock")], capture_output=True)
    assert child.returncode == 0, child.stderr
    with speed_probe_guard():
        pass
`));

test("comparison reserves both budget slots atomically and records full fresh observations once", () => check(String.raw`
auto_heal_settings = lambda: {"enabled": True, "intervalSeconds": 300, "speedLimitMiBPerHour": 1}
assert not auto_budget_slots(2) and not AUTO_SPEED_BUDGET.exists()
assert auto_budget_slots(1) and not auto_budget_slots(1)
auto_heal_settings = lambda: {"enabled": True, "intervalSeconds": 300, "speedLimitMiBPerHour": 0}
auto = EndpointAuto()
auto.probes.ports = {"a": 1, "b": 2}
calls = []
stream_speed = lambda port, size: (calls.append((port, size)) or (10 if port == 1 else 20), size)
rows = [sample("a"), sample("b")]
comparison = auto.paired_comparison("g", "maxspeed", "a", "b", GEN, rows)
assert comparison["passed"] and calls == [(1, AUTO_SPEED_BYTES), (2, AUTO_SPEED_BYTES)]
assert len(rows) == 2 and all(s["speedSource"] == "comparison" and s["speedProbeBytes"] == AUTO_SPEED_BYTES for s in rows)
assert rows[0]["speedMbps"] == 10 and rows[1]["speedMbps"] == 20
assert rows[0]["speedCheckedAt"] == comparison["values"]["a"]["at"]
auto.paired_comparison("g", "maxspeed", "a", "b", GEN, rows)
assert calls[2:] == [(2, AUTO_SPEED_BYTES), (1, AUTO_SPEED_BYTES)]
`));

test("incomplete or budget-limited comparison cannot justify a speed switch", () => check(String.raw`
auto = EndpointAuto()
auto.probes.ports = {"a": 1, "b": 2}
rows = [sample("a"), sample("b")]
auto_budget_slots = lambda count: False
stream_speed = lambda *args: (_ for _ in ()).throw(AssertionError("unexpected download"))
result = auto.paired_comparison("g", "maxspeed", "a", "b", GEN, rows)
assert not result["passed"] and result["values"] == {}
auto_budget_slots = lambda count: True
stream_speed = lambda port, size: (50, size if port == 1 else size // 2)
result = auto.paired_comparison("g", "maxspeed", "a", "b", GEN, rows)
assert not result["passed"] and rows[1]["speedMbps"] is None and rows[1]["speedStatus"] == "failed"
`));

test("ping promotion compares the same witness without changing the historical latency definition", () => check(String.raw`
auto = EndpointAuto()
auto.probes.ports = {"a": 1, "b": 2}
calls = []
auto_curl = lambda port, url: (calls.append((port, url)) or "200", 0.3 if port == 1 else 0.1, 1, 0)
rows = [sample("a"), sample("b")]
result = auto.paired_comparison("g", "leastping", "a", "b", GEN, rows)
assert result["passed"] and calls[0][1] == calls[1][1] == auto_witness("g")[0]
assert rows[0]["latencyMs"] == rows[1]["latencyMs"] == 100
assert rows[0]["promotionLatencyMs"] == 300 and rows[1]["promotionLatencyMs"] == 100
`));

test("failed isolated canary leaves the active override unchanged and expires pending votes", () => check(String.raw`
auto = EndpointAuto()
auto.probes.ports = {"a": 1, "b": 2}
auto.wins["g"] = "b"
auto.win_times["g"] = time.monotonic()
auto_curl = lambda *args: (None, 0, 0, 0)
routing_override = lambda *args: (_ for _ in ()).throw(AssertionError("live route mutated"))
assert not auto.confirm_route("g", "b", "a", 99, "https://witness.invalid", {"200"}, GEN)
assert auto.last_promotion["g"]["status"] == "preflight-failed"
assert "g" not in auto.wins and "g" not in auto.win_times and auto.candidate_cooldown("g", "b")
auto.wins["g"] = "b"
auto.win_times["g"] = time.monotonic() - 601
auto.expire_wins()
assert "g" not in auto.wins
auto.reset()
assert not auto.cooldowns
`));

test("group canary failure verifies rollback and exposes a failed restoration", () => check(String.raw`
auto = EndpointAuto()
auto.probes.ports = {"a": 1, "b": 2}
active = ["a"]
moves = []
def override(group, target):
    moves.append(target)
    active[0] = target
    return True
routing_override = override
routing_targets = lambda group: (active[0], active[0])
auto_curl = lambda port, url: ("200" if port == 2 else None, 0.1, 0.1, 0)
assert not auto.confirm_route("g", "b", "a", 99, "https://witness.invalid", {"200"}, GEN)
assert moves == ["b", "a"] and active[0] == "a" and auto.last_promotion["g"]["status"] == "rollback"
assert not auto.rollback_failed
def broken_override(group, target):
    if target == "b": active[0] = target
    return True
routing_override = broken_override
assert not auto.confirm_route("g", "b", "a", 99, "https://witness.invalid", {"200"}, GEN)
assert auto.rollback_failed and auto.last_promotion["g"]["status"] == "rollback-failed"
`));

test("network change during preflight prevents a live override mutation", () => check(String.raw`
auto = EndpointAuto()
auto.probes.ports = {"b": 2}
count = [0]
def require(generation):
    count[0] += 1
    if count[0] == 2: raise DiagnosticsInterrupted()
require_auto_generation = require
auto_curl = lambda *args: ("200", 0.1, 0.1, 0)
routing_override = lambda *args: (_ for _ in ()).throw(AssertionError("live route mutated"))
try:
    auto.confirm_route("g", "b", "a", 99, "https://witness.invalid", {"200"}, GEN)
    raise AssertionError("generation change ignored")
except DiagnosticsInterrupted:
    pass
`));

test("urgent recovery tries another fresh candidate after failure and bypasses speed budget", () => check(String.raw`
auto = EndpointAuto()
auto.probes.ports = {"a": 1, "b": 2, "c": 3}
active = ["a"]
moves = []
def override(group, target):
    moves.append(target)
    active[0] = target
    return True
routing_override = override
routing_targets = lambda group: (active[0], active[0])
auto_runtime_port = lambda *args: 99
auto.remember_route = lambda *args: None
auto_budget_slots = lambda *args: (_ for _ in ()).throw(AssertionError("speed budget used during outage"))
auto_curl = lambda port, url: ("200" if port in (2, 3) or port == 99 and active[0] == "c" else None, 0.1, 0.1, 0)
rows = {"g": [sample("a", reachable=False), sample("b"), sample("c")]}
current = {"g": "a"}
policies = {"g": CONFIG["routing"]["balancers"][0]}
ranking = {"g": {"b": {"speed": {"score": 100}}, "c": {"speed": {"score": 20}}}}
handled = auto.recover_failed_routes(GEN, "maxspeed", {"g": ["a", "b", "c"]}, rows, current, policies, CONFIG, ranking)
assert handled == {"g"} and moves == ["b", "a", "c"] and current["g"] == "c"
assert auto.decisions["g"]["attemptedCandidates"] == ["b", "c"] and auto.decisions["g"]["status"] == "switched"
`));

test("normal promotion retains two historical wins and validates a fresh adjacent comparison", () => check(String.raw`
auto = EndpointAuto()
auto.probes.ports = {"a": 1, "b": 2}
active = ["a"]
moves = []
def override(group, target):
    moves.append(target)
    active[0] = target
    return True
routing_override = override
routing_targets = lambda group: (active[0], active[0])
auto_runtime_port = lambda *args: 99
auto.remember_route = lambda *args: None
auto_curl = lambda *args: ("200", 0.1, 0.1, 0)
auto.measure = lambda groups, rows: rows.extend([sample("a"), sample("b")])
auto.speed_samples = lambda *args: "measured"
auto.recover_failed_routes = lambda *args: set()
history_proposal = lambda *args: ("b", False, "Historical advantage")
auto_budget_slots = lambda count: True
stream_speed = lambda port, size: (10 if port == 1 else 20, size)
auto.round(GEN, "maxspeed", {"g": ["a", "b"]}, {}, [])
assert moves == [] and auto.decisions["g"]["status"] == "confirm-next"
rows = []
auto.round(GEN, "maxspeed", {"g": ["a", "b"]}, {}, rows)
assert moves == ["b"] and auto.decisions["g"]["status"] == "switched"
assert auto.decisions["g"]["comparison"]["passed"] and len(rows) == 2
assert all(row["speedSource"] == "comparison" for row in rows)
`));

test("manual diagnostics measure speed serially while preserving exhaustive scope", () => check(String.raw`
CONFIG_PATH.write_text(json.dumps(CONFIG))
config_data = lambda: CONFIG
auto_network = lambda: GEN[2]
auto_groups = lambda *args, **kwargs: {"g": ["a", "b"]}
auto = EndpointAuto()
auto.probes.ports = {"a": 1, "b": 2, "c": 3}
auto.probes.ensure = lambda *args: None
auto.measure = lambda groups, rows: rows.extend(sample(tag, group) for group, tags in groups.items() for tag in tags)
probe_exit_ip = lambda port: None
calls = []
auto_speed = lambda port: calls.append(port) or 20
ThreadPoolExecutor = lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("parallel speed downloads"))
rows = []
auto.diagnostics(rows)
assert calls == [1, 2, 3] and len(rows) == 3 and all(row["speedStatus"] == "measured" for row in rows)
`));

test("cooldown prevents normal retries and a failed rollback cannot be reported healthy", () => check(String.raw`
auto = EndpointAuto()
auto.probes.ports = {"a": 1, "b": 2}
active = ["a"]
routing_targets = lambda group: (active[0], active[0])
auto_runtime_port = lambda *args: 99
auto.remember_route = lambda *args: None
auto.measure = lambda groups, rows: rows.extend([sample("a"), sample("b")])
auto.speed_samples = lambda *args: "measured"
auto.recover_failed_routes = lambda *args: set()
history_proposal = lambda *args: ("b", False, "Historical advantage")
auto_budget_slots = lambda count: True
stream_speed = lambda port, size: (10 if port == 1 else 20, size)
auto.fail_candidate("g", "b", "preflight-failed")
routing_override = lambda *args: (_ for _ in ()).throw(AssertionError("cooling candidate retried"))
auto.round(GEN, "maxspeed", {"g": ["a", "b"]}, {}, [])
assert auto.decisions["g"]["status"] == "cooldown" and "g" not in auto.wins
auto.cooldowns.clear()
auto.wins["g"] = "b"
auto.win_times["g"] = time.monotonic()
auto_curl = lambda port, url: ("200" if port == 2 else None, 0.1, 0.1, 0)
def broken_override(group, target):
    if target == "b": active[0] = target
    return True
routing_override = broken_override
auto.round(GEN, "maxspeed", {"g": ["a", "b"]}, {}, [])
assert auto.decisions["g"]["status"] == "rollback-failed" and AUTO_HEAL_STATE["status"] == "error"
`));

test("an outage can use a cooling candidate when it is the only freshly working route", () => check(String.raw`
auto = EndpointAuto()
auto.probes.ports = {"a": 1, "b": 2}
auto.fail_candidate("g", "b", "preflight-failed")
routing_targets = lambda group: ("a", "a")
auto_curl = lambda *args: (None, 0, 0, 0)
auto_runtime_port = lambda *args: 99
calls = []
auto.confirm_route = lambda group, target, *args: calls.append(target) or True
rows = {"g": [sample("a", reachable=False), sample("b")]}
current = {"g": "a"}
handled = auto.recover_failed_routes(GEN, "maxspeed", {"g": ["a", "b"]}, rows, current,
                                    {"g": CONFIG["routing"]["balancers"][0]}, CONFIG, {})
assert handled == {"g"} and calls == ["b"] and current["g"] == "b"
`));

test("cold finite hourly budget can promote after quota returns without reviving expired votes", () => check(String.raw`
clock = [1795500000.0]
time.time = lambda: clock[0]
time.monotonic = lambda: clock[0]
utc_now = lambda: datetime.fromtimestamp(clock[0], timezone.utc).isoformat()
auto_heal_settings = lambda: {"enabled": True, "intervalSeconds": 300, "speedLimitMiBPerHour": 3}
history = {"runs": [], "daily": {}}
load_diagnostics_history = lambda: history
route_history_stats = REAL_HISTORY_STATS
history_proposal = REAL_HISTORY_PROPOSAL
auto = EndpointAuto()
auto.probes.ports = {"a": 1, "b": 2, "c": 3}
active = ["a"]
moves = []
def override(group, target):
    moves.append((clock[0], target))
    active[0] = target
    return True
routing_override = override
routing_targets = lambda group: (active[0], active[0])
auto_runtime_port = lambda *args: 99
auto.remember_route = lambda *args: None
auto_curl = lambda *args: ("200", 0.1, 0.1, 0)
def measure(groups, rows):
    for tag in "abc":
        row = sample(tag)
        row["routeRevision"] = route_revisions(CONFIG)[tag]
        rows.append(row)
auto.measure = measure
downloads = []
stream_speed = lambda port, size: (downloads.append((clock[0], port)) or {1: 10, 2: 30, 3: 5}[port], size)
for tick in range(15):
    clock[0] = 1795500000.0 + tick * 300
    rows = []
    auto.round(GEN, "maxspeed", {"g": ["a", "b", "c"]}, {}, rows)
    history["runs"].append({"network": GEN[2], "startedAt": utc_now(), "finishedAt": utc_now(), "results": rows, "error": None})
    if active[0] == "b": break
assert moves and moves[0][1] == "b" and 1795503600 <= moves[0][0] <= 1795504200, (moves, auto.decisions)
assert len(downloads) == 6, downloads
assert auto.decisions["g"]["comparison"].get("reused")
assert len(auto_budget_attempts(clock[0])) <= 3
`));

test("network change or disabled checks after mutation safely restores only our own override", () => check(String.raw`
auto = EndpointAuto()
auto.probes.ports = {"a": 1, "b": 2, "c": 3}
auto.remember_route = lambda *args: None
active = ["a"]
generation = [GEN]
enabled = [True]
moves = []
auto_generation = lambda: generation[0]
auto_control_generation = lambda: generation[0][:2]
auto_heal_settings = lambda: {"enabled": enabled[0], "intervalSeconds": 300, "speedLimitMiBPerHour": 0}
require_auto_generation = REAL_REQUIRE_GENERATION
routing_targets = lambda group: (active[0], active[0])
def override(group, target):
    assert COMMAND_LOCK.locked()
    moves.append(target)
    active[0] = target
    return True
routing_override = override
case = ["network"]
def curl(port, url):
    acquired = []
    def check_control():
        got = COMMAND_LOCK.acquire(blocking=False)
        acquired.append(got)
        if got: COMMAND_LOCK.release()
    worker = threading.Thread(target=check_control)
    worker.start(); worker.join()
    assert acquired == [True], "network probe held manual command lock"
    if port == 99:
        if case[0] == "network": generation[0] = (*GEN[:2], {"key": "B"})
        elif case[0] == "config": generation[0] = (GEN[0], b"new user config", GEN[2])
        elif case[0] == "override": active[0] = "c"
        elif case[0] == "disabled": enabled[0] = False
    return "200", 0.1, 0.1, 0
auto_curl = curl
for scenario in ("network", "config", "override", "disabled"):
    case[0] = scenario
    generation[0] = GEN
    enabled[0] = True
    active[0] = "a"
    moves.clear()
    try:
        assert not auto.confirm_route("g", "b", "a", 99, "https://witness.invalid", {"200"}, GEN)
    except DiagnosticsInterrupted:
        pass
    if scenario in ("network", "disabled"):
        assert moves == ["b", "a"] and active[0] == "a", (scenario, moves)
    elif scenario == "config":
        assert moves == ["b"] and active[0] == "b"
    else:
        assert moves == ["b"] and active[0] == "c"
`));

test("exhausted emergency canaries cannot report a dead active route as healthy", () => check(String.raw`
auto = EndpointAuto()
auto.probes.ports = {"a": 1, "b": 2, "c": 3}
active = ["a"]
routing_targets = lambda group: (active[0], active[0])
def override(group, target):
    active[0] = target
    return True
routing_override = override
auto_runtime_port = lambda *args: 99
auto.measure = lambda groups, rows: rows.extend([sample("a", reachable=False), sample("b"), sample("c")])
auto_curl = lambda port, url: ("200" if port in (2, 3) else None, 0.1, 0.1, 0)
auto.round(GEN, "leastping", {"g": ["a", "b", "c"]}, {}, [])
assert active[0] == "a" and auto.decisions["g"]["attemptedCandidates"] == ["b", "c"]
assert AUTO_HEAL_STATE["status"] == "unavailable", AUTO_HEAL_STATE
`));

test("comparison order alternates independently for each group and transfer totals remain additive", () => check(String.raw`
auto = EndpointAuto()
auto.probes.ports = {"a": 1, "b": 2}
auto_budget_slots = lambda count: True
calls = []
stream_speed = lambda port, size: (calls.append(port) or 20, size)
rows = [sample("a"), sample("b")]
for row in rows:
    row.update({"speedProbeBytes": AUTO_SPEED_BYTES, "speedTotalProbeBytes": AUTO_SPEED_BYTES})
for group in ("g", "h", "g", "h"):
    auto.paired_comparison(group, "maxspeed", "a", "b", GEN, rows)
assert calls == [1, 2, 1, 2, 2, 1, 2, 1], calls
assert all(row["speedProbeBytes"] == AUTO_SPEED_BYTES and row["speedTotalProbeBytes"] == 5 * AUTO_SPEED_BYTES for row in rows)
`));

test("stable automatic speed rounds reuse evidence while checking latency, and refresh on expiry, force or risk", () => check(String.raw`
auto = EndpointAuto()
auto.probes.ports = {"a": 1, "b": 2, "c": 3, "d": 4}
mode = ["socks"]
auto_probe_transport = lambda: mode[0]
clock = [100.0]
time.monotonic = lambda: clock[0]
stats = {group: {tag: {"speed": {"ready": True, "score": 30, "median": 30},
                       "ping": {"ready": True, "median": 100}} for tag in tags}
         for group, tags in (("g", "ab"), ("h", "cd"))}
route_history_stats = lambda *args: stats
calls = []
stream_speed = lambda port, size: (calls.append(port) or 30, size)
current = {"g": "a", "h": "c"}
def scan(generation=GEN, force=False, latency=100):
    rows = {"g": [sample(tag) for tag in "ab"], "h": [sample(tag, "h") for tag in "cd"]}
    rows["g"][0]["latencyMs"] = latency
    calls.clear()
    state = auto.speed_samples(rows, current, generation, {}, force)
    return state, rows
assert scan()[0] == "measured" and set(calls) == {1,2,3,4}
clock[0] += 300
state, rows = scan()
assert state == "deferred" and calls == [] and set(auto.probe_plan["deferredGroups"]) == {"g","h"}
assert rows["g"][0]["reachable"] and rows["g"][0]["speedMbps"] is None
assert rows["g"][0]["speedStatus"] == "deferred" and rows["g"][0]["speedTotalProbeBytes"] == 0
assert scan(latency=500)[0] == "measured" and set(calls) == {1,2} and set(auto.probe_plan["deferredGroups"]) == {"h"}
stats["g"]["b"]["speed"]["score"] = 45
assert scan()[0] == "measured" and set(calls) == {1,2}
stats["g"]["b"]["speed"]["score"] = 30
stats["g"]["a"]["speed"]["pendingChange"] = {"direction":"worse"}
assert scan()[0] == "measured" and set(calls) == {1,2}
stats["g"]["a"]["speed"].pop("pendingChange")
assert scan(force=True)[0] == "measured" and set(calls) == {1,2,3,4}
clock[0] += 1200
assert scan()[0] == "measured" and set(calls) == {1,2,3,4}
# Identical history and active tags may be present on another physical path.
new_gen = (*GEN[:2], {"key": "A", "path": "other"})
assert scan(new_gen)[0] == "measured" and set(calls) == {1,2,3,4}
assert scan(new_gen)[0] == "deferred"
mode[0] = "smart-dns"
assert scan(new_gen)[0] == "measured" and set(calls) == {1,2,3,4}
assert scan(new_gen)[0] == "deferred"
mode[0] = None
assert scan(new_gen)[0] == scan(new_gen)[0] == "measured"
mode[0] = "socks"
unknown = (*GEN[:2], {"key": "unknown"})
assert scan(unknown)[0] == scan(unknown)[0] == "measured"
auto.reset()
assert scan()[0] == "measured"
`));

test("failed, budget-denied or sharply slower incumbent transfer cannot postpone the next automatic measurement", () => check(String.raw`
auto = EndpointAuto()
auto.probes.ports = {"a": 1, "b": 2}
auto_probe_transport = lambda: "socks"
stats = {tag: {"speed": {"ready": True, "score": 40, "median": 40}, "ping": {"ready": True, "median": 100}} for tag in "ab"}
route_history_stats = lambda *args: {"g": stats}
allowed = [True]
auto_budget_slot = lambda: allowed[0]
rate = [40]
def stream_speed(port, size):
    return (rate[0], size if rate[0] else 0) if port == 1 else (40, size)
def scan(force=False):
    rows = {"g": [sample(tag) for tag in "ab"]}
    state = auto.speed_samples(rows, {"g":"a"}, GEN, {}, force)
    return state, rows["g"][0]["speedStatus"]
assert scan() == ("measured","measured") and scan() == ("deferred","deferred")
rate[0] = 15
assert scan(True) == ("measured","measured") and scan() == ("measured","measured")
rate[0] = None
assert scan() == ("measured","failed")
rate[0] = 40
assert scan() == ("measured","measured") and scan() == ("deferred","deferred")
allowed[0] = False
assert scan(True) == ("budget","budget")
allowed[0] = True
assert scan() == ("measured","measured")
`));

test("a preferred return cannot override an incomplete or much slower paired transfer from a healthy fallback", () => check(String.raw`
auto = EndpointAuto()
CONFIG["routing"]["balancers"][0]["selector"]=["b"]
GEN=(GEN[0],json.dumps(CONFIG).encode(),GEN[2])
auto.probes.ports={"a":1,"b":2}
routing_targets=lambda group: ("a","a")
auto.remember_route=lambda *args: None
auto.measure=lambda groups,rows:rows.extend([sample("a"),sample("b")])
auto.speed_samples=lambda *args:"measured"
rates=[None,5,12]
moves=[]
auto.confirm_route=lambda group,tag,*args: moves.append(tag) or True
stream_speed=lambda port,size: (13.49, size) if port==1 else (rates[0],size if rates[0] else 219881)
for value in (None,5,12):
    rates[0]=value
    auto.wins["g"]="b"
    auto.win_times["g"]=time.monotonic()
    auto.round(GEN,"maxspeed",{"g":["a","b"]},{},[])
    assert len(moves)==(1 if value==12 else 0), (value,moves,auto.decisions)
    assert "comparison" in auto.decisions["g"]
`));

test("AI can escape repeated ChatGPT stalls on a reachable preferred route only to a verified policy candidate", () => check(String.raw`
group="bez-ai-us"
config=copy.deepcopy(CONFIG)
config["routing"]["balancers"]=[{"tag":group,"selector":["a"],"fallbackTag":"b"}]
gen=(GEN[0],json.dumps(config).encode(),GEN[2])
auto=EndpointAuto()
auto.probes.ports={"a":1,"b":2,"outside":3}
active=["a"]; moves=[]; calls=[]
routing_targets=lambda group:(active[0],active[0])
auto.remember_route=lambda *args:None
auto.measure=lambda groups,rows:rows.extend(sample(tag,group) for tag in ("a","b"))
auto.speed_samples=lambda *args:"deferred"
auto.confirm_route=lambda group,tag,*args:moves.append(tag) or True
origin={1:None,2:None}
def head(port,url,expected):
    assert url=="https://chatgpt.com/robots.txt" and port in (1,2)
    calls.append(port)
    return origin[port]
auto_head_latency=head
def scan():
    auto.round(gen,"maxspeed",{group:["a","b"]},{},[])
    return auto.decisions[group]
assert scan()["status"]=="service-degraded" and moves==[]
assert calls.count(1)>=2
origin[2]=220
calls.clear()
assert scan()["status"]=="switched" and moves==["b"] and calls.count(2)>=2, (auto.decisions,moves,calls)
origin[1]=180; active[0]="a"; calls.clear()
assert scan()["status"]=="hold" and calls==[1]
`));

test("midpoint watch is single and bodyless, respects silence and cadence, and only triggers an independently verified round", () => check(String.raw`
auto=EndpointAuto()
group=AI_SERVICE_GROUP
config=copy.deepcopy(CONFIG)
config["routing"]={"rules":[{"balancerTag":group}],"balancers":[{"tag":group,"selector":["a","b"],"fallbackTag":"a"}]}
config["inbounds"]=[{"tag":"bez-canary-"+group,"port":77}]
gen=(GEN[0],json.dumps(config).encode(),GEN[2])
config_data=lambda:config
endpoint_selection=lambda c:GEN[0]
enabled=[True]; interval=[300]
auto_heal_settings=lambda:{"enabled":enabled[0], "intervalSeconds":interval[0], "speedLimitMiBPerHour":0}
auto_generation=lambda:gen
auto_control_generation=lambda:gen[:2]
auto.generation=gen
auto.probes.ensure=lambda *args: None
rounds=[]; calls=[]; response=[180]; clock=[100.]
time.monotonic=lambda:clock[0]
def fake_scan(src,scan,speed):
    assert AUTO_HEAL_STATE["status"] == "checking" and AUTO_HEAL_STATE["healing"]
    rounds.append((clock[0], speed.get("force")))
    # This stub replaces a completed round, including its terminal state.
    AUTO_HEAL_STATE.update({"status":"healthy","healing":False})
record_diagnostics=fake_scan
auto_head_latency=lambda port,url,expected:(calls.append((port,url)) or response[0])
AUTO_HEAL_STATE["status"]="healthy"
auto.schedule_next_round()
clock[0]=249
auto.tick(); assert not calls and not rounds and AUTO_HEAL_STATE["status"] == "healthy"
clock[0]=250
auto.tick(); auto.tick()
assert calls==[(77,AI_SERVICE_URL)] and rounds==[] and auto.round_finished==100
clock[0]=400
auto.tick()
assert len(calls)==1 and rounds==[(400,False)]
response[0]=None; clock[0]=550
auto.tick()
assert len(calls)==2 and rounds==[(400,False),(550,False)]
# Ordinary full and forced rounds do not first run the lightweight watch.
clock[0]=590
auto.tick(True); assert len(calls)==2 and rounds[-1]==(590,True)
interval[0]=60; clock[0]=620; auto.tick()
assert len(calls)==2 and len(rounds)==3
enabled[0]=False; clock[0]=670; auto.tick()
assert len(calls)==2 and len(rounds)==3 and AUTO_HEAL_STATE["status"]=="disabled"
`));

test("a bulk-speed winner is held when the real ChatGPT origin stalls, and a failing post-switch origin rolls back", () => check(String.raw`
auto=EndpointAuto()
auto.probes.ports={"a":1,"b":2}
head={}
def times(port,url,expected):
    return head[port].pop(0)
auto_head_latency=times
head={1:[180,170], 2:[150,None]}
assert not auto.service_promotion_check(group_service_profile(AI_SERVICE_GROUP),"a","b",GEN)["passed"]
head={1:[180,170], 2:[1300,1350]}
assert not auto.service_promotion_check(group_service_profile(AI_SERVICE_GROUP),"a","b",GEN)["passed"]
head={1:[180,170], 2:[250,220]}
assert auto.service_promotion_check(group_service_profile(AI_SERVICE_GROUP),"a","b",GEN)["passed"]
g=AI_SERVICE_GROUP
active=["a"]; changes=[]
routing_targets=lambda group:(active[0],active[0])
def apply(group,target):
    changes.append(target)
    active[0]=target
    return True
routing_override=apply
auto_curl=lambda port,url,**kw:("401",.1,.1,0)
head={2:[220],99:[None]}
assert not auto.confirm_route(g,"b","a",99,*auto_witness(g),GEN)
assert changes==["b","a"] and active[0]=="a"
`));


test("Auto Ping observes active speed without changing the route-selection strategy", () => check(String.raw`
auto = EndpointAuto()
auto.probes.ports = {"a": 1, "b": 2}
routing_targets = lambda group: ("a", "a")
calls = []
stream_speed = lambda port, size: (calls.append((port,size)) or (12.5,size))
auto_budget_slot = lambda: True
rows = {"g": [sample("a"),sample("b")]}
strategies = {"g":"leastping"}
policies = {"g":{"fallbackTag":"b"}}
speed = {"state":"due","force":False}
auto.observe_ping_speeds(["g"],strategies,rows,policies,GEN,speed)
assert calls == [(1,AUTO_SPEED_BYTES)]
assert rows["g"][0]["speedMbps"] == 12.5
assert rows["g"][1]["speedMbps"] is None
assert speed["state"] == "measured"
rows = {"g":[sample("a"),sample("b")]}
speed = {"state":"due"}
auto.observe_ping_speeds(["g"],strategies,rows,policies,GEN,speed)
assert len(calls)==1 and speed["state"]=="deferred"
auto.active_speed_at.clear()
auto_budget_slot = lambda: False
speed = {"state":"due"}
auto.observe_ping_speeds(["g"],strategies,rows,policies,GEN,speed)
assert len(calls)==1 and speed["state"]=="budget"
auto_budget_slot = lambda: True
speed = {"state":"due"}
auto.observe_ping_speeds(["g"],{"g":"maxspeed"},rows,policies,GEN,speed)
assert len(calls)==1
`));
