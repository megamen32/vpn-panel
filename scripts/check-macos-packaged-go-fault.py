"""Exact installed watchdog natural expiry, package-owned resolver and file/route proof."""
import json
import os
import pathlib
import runpy
import subprocess
import sys
import time

uptime = runpy.run_path("scripts/macos-fixture-uptime.py")["uptime_seconds"]
lease, app, cli, web, case = map(pathlib.Path, sys.argv[1:])
fault = float((case / "fault-uptime").read_text())
assert 0 <= uptime() - fault <= 20, "bad boot-relative fault clock"
status = {}
receipt = {}
while uptime() < fault + 100:
    result = subprocess.run([str(lease / "watchdog"), "status", "--dir", str(lease)],
                            capture_output=True, check=True, timeout=5)
    status = json.loads(result.stdout)
    receipt = status.get("receipt", {})
    replay = receipt.get("setupFileReplay")
    if replay:
        assert status["phase"] == "expired" and status["watchdogAlive"] is True
        assert status["manualStop"] is True and status["safeOff"] is True and receipt["forced"] is False
        proof = replay.pop("guardedNetworkWitness", None)
        assert proof == {"status": "root-readback-observed", "routePreimageMatches": True,
                         "dnsPreimageMatches": True, "activationPermitted": False,
                         "guardedRouteCheckpointVerified": True, "guardedDNSCheckpointVerified": True}, proof
        assert replay == {"status": "acknowledged-files-restored", "restored": 3,
                          "alreadyBefore": 2, "unacknowledged": 0, "servicesRestarted": False}, replay
        activation = case.joinpath("active-generation").read_text().strip()
        ack = subprocess.check_output(["/usr/bin/sudo", "-n", "/bin/cat",
             "/Library/Application Support/BezVPN/native-watchdog-scoped-dns-restored"], text=True).splitlines()
        assert len(ack) == 4 and ack[2] == activation
        assert os.readlink(cli) == "./fixture-previous"
        assert (app / "config.json").read_bytes() == b"prior configuration\n"
        assert not os.path.lexists(web)
        now = uptime()
        expiry = json.loads((lease / "state.json").read_bytes())["expiredAtUptime"]
        assert 0 < now - expiry <= now - fault <= 100
        print(json.dumps({"verified": True, "packagedGo": True, "scopedDNSUndo": True, "ownedRoute": True,
                          "restoredFiles": 3, "servicesRestarted": False,
                          "faultSeconds": round(now - fault,3), "expirySeconds": round(now - expiry,3)}))
        break
    time.sleep(0.5)
else:
    print(json.dumps({"phase": status.get("phase"), "cleanupPhase": receipt.get("cleanupPhase"),
                      "errors": [str(e).replace(str(pathlib.Path.home()), "<home>")[:160]
                                 for e in receipt.get("errors", [])[:5]]}), file=sys.stderr)
    raise SystemExit("real package watchdog did not prove combined safe off within 100 seconds")
