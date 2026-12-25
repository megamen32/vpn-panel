#!/usr/bin/env python3
"""Actual old and fixture Python fleet operator, no live key or configuration."""
import hashlib
import json
import pathlib
import secrets
import shutil
import stat
import subprocess
import sys

ROOT=pathlib.Path(__file__).resolve().parents[2]
SCRIPT=ROOT/"scripts/register-vpn-fleet.py"
RAW=b'{"unknown":{"n":123456789012345678901},"vps_list":[{"id":"finland-helsinki","host":"fi-vpn.example.com","private_key":"fixture-existing-key","opaque":1.2300e+4}],"nodes":[{"id":"fixture-relay","enabled":false,"unknown":"opaque\\u0031","query":{"old":"old"}},{"id":"de-xhttp-h2","enabled":false,"public_catalog":false},{"id":"other","untouched":1.2300e+4}]}'
FLEET={"only":{"endpoint":"fixture-relay","label":"Synthetic","address":"192.0.2.10","domain":"fixture.invalid"}}
sha=lambda b:hashlib.sha256(b).hexdigest()
def fixture(fn):
    root=pathlib.Path("/tmp")/("bezvpn-legacy-fence-"+secrets.token_hex(3))
    root.mkdir(mode=0o700)
    try:
        # Legacy source uses its script directory to find fleet JSON. A copy
        # of the ACTUAL script with explicit synthetic registry avoids the
        # missing private production registry and never reads the real key.
        (root/"scripts").mkdir(); (root/"deploy").mkdir()
        copy=root/"scripts"/SCRIPT.name;shutil.copyfile(SCRIPT,copy)
        (root/"deploy"/"vpn-fleet.json").write_text(json.dumps(FLEET))
        file=root/"secure.json";file.write_bytes(RAW);file.chmod(0o600)
        (root/"fleet.fixture.json").write_text(json.dumps(FLEET))
        (root/"fleet.fixture.json").chmod(0o600)
        (root/"fleet-key.fixture").write_text("fixture-key-not-a-credential")
        (root/"fleet-key.fixture").chmod(0o600)
        fn(root,file,copy)
    finally:
        shutil.rmtree(root)
def run(root,file,script,args):
    return subprocess.run([sys.executable,str(script),*args],capture_output=True,timeout=10,
        env={"PATH":"/usr/bin:/bin","HOME":str(root),"VPN_PANEL_SECURE_CONFIG":str(file),
             "VPN_PANEL_LEGACY_SECURE_FIXTURE":"1","VPN_PANEL_SECURE_FIXTURE_OPERATOR":sys.argv[1]})
def marker(root,file,copy):
    (root/".secure.native-owner").write_text("unknown")
    r=run(root,file,copy,["fixture-relay"])
    assert r.returncode!=0,"actual legacy fleet operator bypassed native marker"
    assert file.read_bytes()==RAW
fixture(marker)
print("actual Python fleet fixture marker denial")

def full(root,file,copy):
    # Actual old source default with an existing FI entry: no key read.
    prior=root/"scripts"/"prior.py"
    prior.write_bytes(subprocess.check_output(["git","show","10e29c3f335a21ff6dbaadaace79495ee1c255cf:scripts/register-vpn-fleet.py"],cwd=ROOT))
    args=["fixture-relay","de-xhttp-h2"]
    env={"PATH":"/usr/bin:/bin","HOME":str(root),"VPN_PANEL_SECURE_CONFIG":str(file)}
    legacy=subprocess.run([sys.executable,str(prior),*args],capture_output=True,timeout=10,env=env)
    assert legacy.returncode==0,legacy.stderr
    legacy_raw=file.read_bytes()
    expected=json.loads(legacy_raw)
    for b in root.glob("secure.before-fleet-*.json"):
        assert b.read_bytes()==RAW and stat.S_IMODE(b.stat().st_mode)==0o600
        b.unlink()
    file.write_bytes(RAW)
    current_default=subprocess.run([sys.executable,str(copy),*args],capture_output=True,timeout=10,env=env)
    assert current_default.returncode==0 and current_default.stdout==legacy.stdout
    assert file.read_bytes()==legacy_raw
    for b in root.glob("secure.before-fleet-*.json"):
        assert b.read_bytes()==RAW and stat.S_IMODE(b.stat().st_mode)==0o600
        b.unlink()
    file.write_bytes(RAW)
    applied=run(root,file,copy,args)
    assert applied.returncode==0,applied.stderr
    next_raw=file.read_bytes()
    assert json.loads(next_raw)==expected
    for literal in [b"123456789012345678901",b'1.2300e+4',b'"unknown":"opaque\\u0031"',b'"private_key":"fixture-existing-key"']:
        assert literal in next_raw
    backup=root/(".secure.legacy-backup-"+sha(RAW))
    assert backup.read_bytes()==RAW and stat.S_IMODE(backup.stat().st_mode)==0o600
    inode=file.stat().st_ino
    assert run(root,file,copy,args).returncode==0 and file.stat().st_ino==inode and file.read_bytes()==next_raw
    rollback=["--rollback-fixture",sha(RAW),sha(next_raw),*args]
    drift=next_raw.replace(b'"unknown":',b'"drift":',1)
    file.write_bytes(drift)
    assert run(root,file,copy,rollback).returncode!=0 and file.read_bytes()==drift
    file.write_bytes(next_raw)
    assert run(root,file,copy,rollback).returncode==0 and file.read_bytes()==RAW
    assert b"fixture-existing-key" not in applied.stdout+applied.stderr
fixture(full)
print("actual default Python semantic oracle and native exact raw/noop/backup/rollback")

def missing_fi(root,file,copy):
    raw=b'{"nodes":[{"id":"other","untouched":1.2300e+4}],"secret":"synthetic"}'
    file.write_bytes(raw)
    # No actual historical SSH path is touched: missing fixture key denied.
    (root/"fleet-key.fixture").unlink()
    assert run(root,file,copy,["fixture-relay"]).returncode!=0 and file.read_bytes()==raw
    key=root/"fleet-key.fixture";key.write_text("not-approved");key.chmod(0o600)
    assert run(root,file,copy,["fixture-relay"]).returncode!=0 and file.read_bytes()==raw
    key.write_text("fixture-key-not-a-credential")
    assert run(root,file,copy,["unknown"]).returncode!=0 and file.read_bytes()==raw
    assert run(root,file,copy,["fixture-relay"]).returncode==0
    result=json.loads(file.read_bytes())
    assert result["vps_list"][0]["private_key"]=="fixture-key-not-a-credential"
    assert result["vps_list"][0]["id"]=="finland-helsinki"
    assert result["nodes"][1]["id"]=="fixture-relay"
    assert b"1.2300e+4" in file.read_bytes()
fixture(missing_fi)
print("missing FI requires explicit synthetic-only key and exact allowed endpoint input")

def stale_plan(root,file,copy):
    args=["fixture-relay"]
    cmd=[sys.argv[1]]
    env={"PATH":"/usr/bin:/bin","HOME":str(root)}
    r=subprocess.run([*cmd,"inspect",str(root),*args],capture_output=True,timeout=10,env=env)
    assert r.returncode==0
    reviewed=json.loads(r.stdout)
    changed={"only":{**FLEET["only"],"label":"different"}}
    (root/"fleet.fixture.json").write_text(json.dumps(changed))
    r=subprocess.run([*cmd,"apply",str(root),reviewed["revision"],reviewed["candidateRevision"],*args],capture_output=True,timeout=10,env=env)
    assert r.returncode!=0 and file.read_bytes()==RAW
    (root/"fleet.fixture.json").write_text(json.dumps({"only":{**FLEET["only"],"address":"8.8.8.8"}}))
    assert run(root,file,copy,args).returncode!=0 and file.read_bytes()==RAW
fixture(stale_plan)
print("changed auxiliary plan and non-synthetic network address denied before write")

def order_and_malformed(root,file,copy):
    fleet={"z-first":{**FLEET["only"],"endpoint":"z-relay"},"a-second":{**FLEET["only"],"endpoint":"a-relay"}}
    registry=root/"fleet.fixture.json"
    registry.write_text(json.dumps(fleet))
    assert run(root,file,copy,["a-relay","z-relay"]).returncode==0
    assert [r["id"] for r in json.loads(file.read_bytes())["nodes"]][-2:]==["z-relay","a-relay"]
    file.write_bytes(RAW)
    registry.write_text(json.dumps({"a":FLEET["only"],"b":FLEET["only"]}))
    assert run(root,file,copy,["fixture-relay"]).returncode!=0 and file.read_bytes()==RAW
    registry.write_text(json.dumps(FLEET));file.write_bytes(RAW.replace(b'"id":"other"',b'"id":"fixture-relay"'))
    before=file.read_bytes()
    assert run(root,file,copy,["fixture-relay"]).returncode!=0 and file.read_bytes()==before
    file.write_bytes(RAW)
    registry.unlink();registry.symlink_to(root/"deploy"/"vpn-fleet.json")
    assert run(root,file,copy,["fixture-relay"]).returncode!=0 and file.read_bytes()==RAW
fixture(order_and_malformed)
print("exact registry insertion order, duplicate identities and symlink admission")
