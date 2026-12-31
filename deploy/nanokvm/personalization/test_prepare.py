"""Synthetic protected per-card staging, never a real credential/image."""
import base64
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tarfile
import tempfile
import unittest

TOOL=Path(__file__).with_name("prepare.py")
NAMES={"hostname","subscription","tunnel.conf","device_key","known_hosts","authorized_keys","kvm_password"}
# Public wire-shaped toy bytes, not generated SSH keys.
def pub(n):
    field=lambda b: struct.pack(">I",len(b))+b
    return b"ssh-ed25519 "+base64.b64encode(field(b"ssh-ed25519")+field(bytes([n])*32))
# This shim injects only the synthetic private-key inspector. Production CLI
# has no fixture flag/environment override for the trusted OpenSSH inspector.
SHIM = r"""
import importlib.util,os,sys
spec=importlib.util.spec_from_file_location('prepare',sys.argv[1])
m=importlib.util.module_from_spec(spec);sys.modules[spec.name]=m;spec.loader.exec_module(m)
import base64,struct
def fake(fd):
    data=os.pread(fd,4096,0)
    if data not in (b'fictional-device-A\n',b'fictional-device-B\n',b'fictional-device-C\n'):
        raise m.Refused('device key invalid')
    n=data[-2]
    field=lambda b:struct.pack('>I',len(b))+b
    return b'ssh-ed25519 '+base64.b64encode(field(b'ssh-ed25519')+field(bytes([n])*32))
raise SystemExit(m.main(sys.argv[2:], inspect_key=fake))
"""

class Personal(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name).resolve()
        self.inputs=self.root/"inputs"
        self.inputs.mkdir(mode=0o700)
        self.out=self.root/"out"
        self.card("gift-a",22001,b"fictional-device-A",b"fixture-alpha")
        self.card("gift-b",22002,b"fictional-device-B",b"fixture-beta")

    def put(self, path, data):
        path.write_bytes(data)
        path.chmod(0o600)

    def card(self,name,port,key,token):
        folder=self.inputs/name
        folder.mkdir(mode=0o700)
        files={
            "hostname":name.encode()+b"\n",
            "subscription":b"https://vpn.bezrabotnyi.com/sub/"+token+b"\n",
            "tunnel.conf":f"SERVER_HOST=relay.fixture.invalid\nSERVER_PORT=2222\nSERVER_USER=dev-{name}\nREMOTE_PORT={port}\n".encode(),
            "device_key":key+b"\n",
            "known_hosts":b"[relay.fixture.invalid]:2222 "+pub(7)+b"\n",
            "authorized_keys":pub(8)+b" fixture-admin\n",
            "kvm_password":b"fictional-password-"+name.encode()+b"\n",
        }
        for f,data in files.items():self.put(folder/f,data)

    def run_tool(self,*,real=False):
        argv=["python3",str(TOOL)] if real else ["python3","-c",SHIM,str(TOOL)]
        return subprocess.run(argv+["--inputs",str(self.inputs),"--output",str(self.out)],capture_output=True,text=True)

    def refused(self):
        result=self.run_tool()
        self.assertNotEqual(result.returncode,0,result.stdout+result.stderr)
        self.assertIn("personalization=REFUSED",result.stdout)
        self.assertFalse(self.out.exists())
        for secret in ("fixture-alpha","fixture-beta","fictional-device", "relay.fixture.invalid", "fictional-password"):
            self.assertNotIn(secret,result.stdout+result.stderr)

    def test_exact_two_protected_rootfs_overlays_no_activation(self):
        result=self.run_tool()
        self.assertEqual(result.returncode,0,result.stdout+result.stderr)
        self.assertIn("STAGED_ONLY",result.stdout)
        self.assertEqual(self.out.stat().st_mode&0o777,0o700)
        manifest=json.loads((self.out/"overlay-manifest.json").read_text())
        self.assertEqual(manifest["state"],"staged-only-production-gate-disabled")
        self.assertEqual(len(manifest["cards"]),2)
        self.assertEqual((manifest["destination"], manifest["uid"], manifest["gid"],
                          manifest["directory_mode"], manifest["file_mode"]),
                         ("/etc/bezvpn-enroll",0,0,"0700","0600"))
        for card in manifest["cards"]:
            overlay=self.out/card["directory"]
            self.assertEqual(overlay.stat().st_mode&0o777,0o700)
            self.assertEqual({f.name for f in overlay.iterdir()},NAMES)
            for path in overlay.iterdir():
                self.assertEqual(path.stat().st_mode&0o777,0o600)
                self.assertEqual(path.read_bytes(),(self.inputs/card["hostname"]/path.name).read_bytes())
        self.assertEqual((self.out/"overlay-manifest.json").stat().st_mode&0o777,0o600)
        for secret in ("fixture-alpha","fixture-beta","fictional-device","relay.fixture.invalid","fictional-password"):
            self.assertNotIn(secret,result.stdout+result.stderr)
        self.assertEqual(self.run_tool().returncode,1)

    def test_duplicate_subscription_port_and_device_key_refuse(self):
        a,b=self.inputs/"gift-a",self.inputs/"gift-b"
        orig=(b/"subscription").read_bytes()
        self.put(b/"subscription",(a/"subscription").read_bytes());self.refused()
        self.put(b/"subscription",orig)
        conf=(b/"tunnel.conf").read_bytes()
        self.put(b/"tunnel.conf",conf.replace(b"22002",b"22001"));self.refused()
        self.put(b/"tunnel.conf",conf)
        self.put(b/"device_key",(a/"device_key").read_bytes());self.refused()

    def test_duplicate_hostname_or_missing_identity_and_unknown_extra_refuse(self):
        b=self.inputs/"gift-b"
        self.put(b/"hostname",b"gift-a\n");self.refused()
        self.put(b/"hostname",b"gift-b\n")
        self.put(b/"initial_password",b"fictional-extra\n");self.refused()
        (b/"initial_password").unlink()
        (b/"hostname").unlink();self.refused()

    def test_password_missing_corrupt_or_duplicate_refuse_before_output(self):
        a,b=self.inputs/"gift-a",self.inputs/"gift-b"
        orig=(b/"kvm_password").read_bytes()
        self.put(b/"kvm_password",(a/"kvm_password").read_bytes());self.refused()
        self.put(b/"kvm_password",b"weak\n");self.refused()
        self.put(b/"kvm_password",orig+b"extra\n");self.refused()
        (b/"kvm_password").unlink();self.refused()

    def test_corrupt_subscription_pin_and_admin_private_refuse(self):
        b=self.inputs/"gift-b"
        url=(b/"subscription").read_bytes()
        self.put(b/"subscription",url+b"extra\n");self.refused()
        self.put(b/"subscription",url)
        pin=(b/"known_hosts").read_bytes()
        self.put(b/"known_hosts",pin.replace(b"2222",b"2223"));self.refused()
        self.put(b/"known_hosts",pin)
        self.put(b/"authorized_keys",b"fictional-device-private\n");self.refused()

    def test_unsafe_permissions_symlink_hardlink_and_real_invalid_key_refuse(self):
        b=self.inputs/"gift-b"
        (b/"device_key").chmod(0o644);self.refused()
        (b/"device_key").chmod(0o600)
        result=self.run_tool(real=True)
        self.assertNotEqual(result.returncode,0)
        self.assertFalse(self.out.exists())
        (b/"device_key").unlink()
        (b/"device_key").symlink_to(self.inputs/"gift-a/device_key");self.refused()
        (b/"device_key").unlink()
        os.link(self.inputs/"gift-a/device_key",b/"device_key");self.refused()

if __name__=="__main__":
    unittest.main()
