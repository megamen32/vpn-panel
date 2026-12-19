"""Disposable native fixture; launches actual newly built, verified passive binaries."""
import hashlib
import http.client
import json
import pathlib
import subprocess
import sys
import time

runtime, lease, fault = map(pathlib.Path, sys.argv[1:])
state = json.loads((lease / "state.json").read_text())
stop = lease.parent / "STOP.json"
original = stop.read_bytes()
latch = json.loads(original)
assert latch["leaseId"] == state["leaseId"] and latch["reason"] == "control-contact-lost"
port, lease_id = 28110, state["leaseId"]
sha = lambda data: hashlib.sha256(data).hexdigest()
def command(who=lease_id, digest=sha(original)):
    return [str(runtime / "bez"), "serve", "--port", str(port),
            "--passive-lease", who, "--passive-stop-sha", digest]
def denied(args):
    trial = subprocess.run(args, capture_output=True, timeout=15)
    assert trial.returncode != 0, "unauthorized native passive process was admitted"
def call(method, route):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=1)
    try:
        connection.request(method, route)
        response = connection.getresponse()
        return response.status, response.read()
    finally:
        connection.close()
denied(command("foreign-lease"))
denied([str(runtime/"bez"), "serve", "--port", str(port)])
proc = subprocess.Popen(command(), stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
try:
    until=time.monotonic()+15
    while time.monotonic()<until:
        if proc.poll() is not None:
            raise RuntimeError("actual passive bez exited: " + proc.stderr.read().decode()[:250])
        try:
            status,data=call("GET","/api/v1/state")
            if status==200: break
        except (ConnectionError,OSError):
            pass
        time.sleep(0.1)
    else:
        raise RuntimeError("actual passive Bez did not open local status")
    data=json.loads(data)
    assert data["connection"]=="off" and not data["menu"]
    assert call("POST","/api/v1/actions")[0]==405
    assert call("GET","/api/v1/session")[0]==404
    assert json.loads(subprocess.check_output([str(runtime/"bez-tray"),"--snapshot"],timeout=8))["connection"]=="off"
    now=time.monotonic()
    elapsed_expiry=now-state["expiredAtUptime"]
    elapsed_fault=now-float(fault.read_text())
    assert 0<elapsed_expiry<=100 and elapsed_fault>=elapsed_expiry
    print(json.dumps({"phase":"actual-compatible-passive-client-ready","expiryToHealthy":round(elapsed_expiry,3),
                      "faultToHealthy":round(elapsed_fault,3),"traySnapshot":True,"productionRebind":False}))
    explicit=dict(latch,reason="manual-stop")
    temporary=stop.with_suffix(".explicit-fixture")
    with temporary.open("x") as stream: json.dump(explicit,stream)
    temporary.chmod(0o600); temporary.replace(stop)
    assert proc.wait(timeout=5)==0, "passive process did not exit on replaced STOP"
    denied(command(digest=sha(stop.read_bytes())))
finally:
    if proc.poll() is None: proc.terminate(); proc.wait(timeout=5)
