#!/usr/bin/env python3
"""Actual Python operator fixture only: never uses real secure config."""
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile

ROOT=Path(__file__).resolve().parents[2]
SCRIPT=ROOT/"scripts/repair-de-h2-mobile-fingerprint.py"
RAW=b'{"unknown":{"n":123456789012345678901},"nodes":[{"id":"de-xhttp-h2","port":28443,"query":{"type":"xhttp","security":"tls","fp":"chrome","opaque":1.2300e+4},"private":"fixture-only\\u0031"},{"id":"other","port":9,"query":{"fp":"chrome"}}]}'
NEXT=RAW.replace(b'"fp":"chrome"',b'"fp":"firefox"',1)
sha=lambda b:hashlib.sha256(b).hexdigest()
def fixture(fn):
    root=Path("/tmp")/("bezvpn-legacy-fence-"+secrets.token_hex(3))
    root.mkdir(mode=0o700)
    try:
        file=root/"secure.json"
        file.write_bytes(RAW);file.chmod(0o600)
        fn(root,file)
    finally:
        shutil.rmtree(root)
def run(root,file,args):
    return subprocess.run([sys.executable,str(SCRIPT),*args],capture_output=True,timeout=10,
        env={"PATH":"/usr/bin:/bin","HOME":str(root),"VPN_PANEL_SECURE_CONFIG":str(file),
             "VPN_PANEL_LEGACY_SECURE_FIXTURE":"1","VPN_PANEL_SECURE_FIXTURE_OPERATOR":sys.argv[1]})
def marker(root,file):
    (root/".secure.native-owner").write_text("unknown")
    result=run(root,file,["--apply"])
    assert result.returncode!=0,"old fixture operator bypassed native marker"
    assert file.read_bytes()==RAW
fixture(marker)
print("actual Python fingerprint fixture marker denial")

def full(root,file):
    dry=run(root,file,[])
    assert dry.returncode==0,dry.stderr
    assert b"input-sha256=" + sha(RAW).encode() in dry.stdout
    assert file.read_bytes()==RAW
    applied=run(root,file,["--apply"])
    assert applied.returncode==0,applied.stderr
    assert file.read_bytes()==NEXT
    backup=root/(".secure.legacy-backup-"+sha(RAW))
    assert backup.read_bytes()==RAW and stat.S_IMODE(backup.stat().st_mode)==0o600
    inode=file.stat().st_ino
    noop=run(root,file,["--apply"])
    assert noop.returncode==0 and b"unchanged" in noop.stdout and file.stat().st_ino==inode
    drift=NEXT.replace(b'"unknown":',b'"changedExternally":')
    file.write_bytes(drift)
    rollback=["--rollback-fixture",sha(RAW),sha(NEXT)]
    assert run(root,file,rollback).returncode!=0 and file.read_bytes()==drift
    file.write_bytes(NEXT)
    assert run(root,file,rollback).returncode==0
    assert file.read_bytes()==RAW and backup.read_bytes()==RAW
    assert b"fixture-only" not in applied.stdout and b"fixture-only" not in applied.stderr
fixture(full)
def malformed(root,file):
    for raw in [RAW.replace(b"28443",b"123"),RAW.replace(b'"type":"xhttp"',b'"type":"other"'),
                RAW.replace(b'"id":"other"',b'"id":"de-xhttp-h2"'),RAW.replace(b'"opaque":',b'"fp":"chrome","opaque":')]:
        file.write_bytes(raw)
        assert run(root,file,["--apply"]).returncode!=0 and file.read_bytes()==raw
    file.write_bytes(RAW)
    backup=root/(".secure.legacy-backup-"+sha(RAW))
    backup.write_bytes(b"unknown backup");backup.chmod(0o600)
    assert run(root,file,["--apply"]).returncode!=0
    assert file.read_bytes()==RAW and backup.read_bytes()==b"unknown backup"
    assert (root/".secure.legacy-lease").exists()
fixture(malformed)
print("actual Python native fixture operator: exact raw apply/noop/rollback and malformed/unknown backup deny")

def default_parity(root,file):
    old=root/"prior.py"
    old.write_bytes(subprocess.check_output(["git","show","7be586e4c59b721ea29f7f252cbe3022c6388244:scripts/repair-de-h2-mobile-fingerprint.py"],cwd=ROOT))
    outputs=[]
    for script in [old,SCRIPT]:
        file.write_bytes(RAW)
        env={"PATH":"/usr/bin:/bin","HOME":str(root),"VPN_PANEL_SECURE_CONFIG":str(file)}
        dry=subprocess.run([sys.executable,str(script)],env=env,capture_output=True,timeout=10)
        assert dry.returncode==0 and file.read_bytes()==RAW
        applied=subprocess.run([sys.executable,str(script),"--apply"],env=env,capture_output=True,timeout=10)
        assert applied.returncode==0,applied.stderr
        backups=list(root.glob("secure.before-de-h2-fingerprint-*.json"))
        assert len(backups)==1 and backups[0].read_bytes()==RAW
        assert stat.S_IMODE(backups[0].stat().st_mode)==0o600
        normalized=applied.stdout.replace(str(backups[0]).encode(),b"<backup>")
        outputs.append((dry.stdout,normalized,file.read_bytes()))
        backups[0].unlink()
    assert outputs[0]==outputs[1]
fixture(default_parity)
print("actual prior/default Python dry-run/apply output, bytes and protected backup parity")
