import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import test from "node:test";
import { macosBezWebUiPython } from "../src/macos-installer.js";

test("Mac embeds the same service-health module that HAOS and Linux import", () => {
  const core = readFileSync(new URL("../deploy/haos/transparent-smart-edge-addon/rootfs/usr/lib/bez/route_health_core.py", import.meta.url), "utf8");
  const installed = macosBezWebUiPython(JSON.stringify("https://example.invalid"), JSON.stringify("dummy"));
  assert.ok(installed.includes(core));
  assert.equal(installed.indexOf(core), installed.lastIndexOf(core));
});

test("headless decisions share historical scoring, confirmation and the final paired comparison", () => {
  const result = spawnSync("python3", ["-B", "-c", String.raw`
from sys import path
path.insert(0, "src")
from route_health_core import decide_route

epoch = 1795500000
def round_(active, state, t, a, b, confirmed=False):
    observations = {"a": {"ok": a is not None and a > 0 if a is not None else None, "latency_ms": a, "confirmed": confirmed},
                    "b": {"ok": b is not None and b > 0 if b is not None else None, "latency_ms": b}}
    return decide_route(active, observations, state, epoch+t)

first = round_("a", {}, 0, 900, 100)
assert first["action"] == "hold" and first["state"]["target"] == "b"
repeat = round_("a", first["state"], 0, 900, 100)
assert repeat["action"] == "hold" and repeat["state"] == first["state"]
soon = round_("a", first["state"], 10, 900, 100)
assert soon["action"] == "hold"
decided = round_("a", soon["state"], 60, 900, 100)
assert (decided["action"], decided["selected"]) == ("switch", "b")

failed = round_("b", {}, 0, 120, 0)
assert failed["action"] == "hold"
assert round_("b", failed["state"], 60, 125, 0)["selected"] == "a"
assert round_("a", {}, 0, 0, 380, confirmed=True)["selected"] == "b"
assert round_("a", {}, 0, None, 380)["action"] == "hold"
assert round_("b", {}, 0, 0, 0)["action"] == "unavailable"
assert round_("b", failed["state"], 2000, 122, 0)["action"] == "hold"

state = {}
for t in range(0, 1800, 120):
    state = round_("a", state, t, 80, 350)["state"]
assert round_("a", state, 1800, 90, 5)["action"] == "hold"
# History can still propose a slower candidate. The fresh paired service probe
# must agree before committing a voluntary switch.
state = {}
for t in range(0, 1800, 120):
    state = round_("a", state, t, 600, 50)["state"]
state = round_("a", state, 1800, 650, 50)["state"]
if "target" not in state:
    state = round_("a", state, 1920, 650, 50)["state"]
held = round_("a", state, 2100, 80, 500)
assert held["action"] == "hold"
`], { encoding: "utf8" });
  assert.equal(result.status, 0, result.stderr);
});


test("stability policy promotes reliable sufficient latency and resists a faster lossy route", () => {
  const result = spawnSync("python3", ["-B", "-c", String.raw`
from sys import path
path.insert(0, "src")
from route_health_core import decide_route
epoch=1795500000
def round_(active,state,t,a,b,policy="stability"):
    def obs(v): return {"ok": v is not None and v > 0 if v is not None else None, "latency_ms": v}
    return decide_route(active, {"de":obs(a),"fi":obs(b)}, state, epoch+t, policy=policy)
state={}
for i in range(60):
    state=round_("de",state,i*60,0 if i%12==0 else 390,710,policy="balanced")["state"]
first=round_("de",state,3600,390,710)
assert first["action"]=="hold" and first["state"]["target"]=="fi", first
repeat=round_("de",first["state"],3610,390,710)
assert repeat["action"]=="hold", repeat
second=round_("de",repeat["state"],3660,390,710)
assert second["action"]=="switch" and second["selected"]=="fi", second
for i in range(62,70):
    second=round_("fi",second["state"],i*60,390,710)
    assert second["action"]=="hold", second
state={}
for i in range(30):
    state=round_("de",state,i*60,0 if i%6==0 else 390,3500)["state"]
assert round_("de",state,1800,390,3500)["action"]=="hold"
`], { encoding: "utf8" });
  assert.equal(result.status, 0, result.stderr);
});
