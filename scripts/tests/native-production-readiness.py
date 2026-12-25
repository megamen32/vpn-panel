#!/usr/bin/env python3
"""Actual installed executable preflight: must not touch supplied sentinel startup paths."""
import json, os, pathlib, subprocess, sys
bundle = pathlib.Path(sys.argv[1]).resolve(strict=True)
start = bundle / "start"
exe = bundle / "bin/bez-panel-server"
env = {"PATH": "/usr/bin:/bin", "HOME": "/nonexistent", "PGHOST": "/nonexistent"}
def denied(args):
    p = subprocess.run(args, env=env, capture_output=True, timeout=5)
    assert p.returncode != 0, "unqualified production boot was accepted"
    result = json.loads(p.stdout)
    assert result["ready"] is False
    assert result["publicExplicit"] == 132 and result["internalExplicit"] == 1
    assert result["directAdminExplicit"] == 93
    assert result["conditionalAdmin"] == 34
    assert result["productionQualified"] == 0
    assert result["clientVersion"] == "1.4.3"
    assert result["expectedClientVersion"] == "1.4.4"
    assert "client-version-mismatch" in result["blockers"]
    assert "actual-production-route-receipts-missing" in result["blockers"]
    assert "secure-owner-handoff-unqualified" in result["blockers"]
    ids = [(r["listener"], r["method"], r["path"]) for r in result["routes"]]
    assert len(ids) == len(set(ids)) == 133
    assert sum(r["evidence"] == "conditional-native-admin" for r in result["routes"]) == 34
    assert sum(r["evidence"] == "fixture-only-admin" for r in result["routes"]) == 5
    assert all(r["productionQualified"] is False for r in result["routes"])
    return result
direct=denied([str(exe),"--verify-production-readiness","1.4.4"])
assert denied([str(start),"--production-readiness","1.4.4"]) == direct
assert denied([str(start),"--production","1.4.4","0","https://fixture.invalid","--admin-users-pg-env","UNAUTHORIZED_SENTINEL"]) == direct
print("installed production preflight fails closed before startup; exact inventory and client version mismatch verified")
