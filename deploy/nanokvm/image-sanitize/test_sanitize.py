"""Black-box synthetic staging only, no real device, file or network."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

HERE=Path(__file__).parent
TOOL=HERE/"sanitize.py"
MANIFEST={"schema":1,"target":"sipeed-nanokvm","firmware":"1.4.3","firmware_commit":"3b2ba7c0c1214f44da9d328f90bbdd025fac0413","gateway":"0.1.1","layout":"unmounted-extracted-rootfs-and-bootfs"}
ELF=b"\x7fELF\x02\x01"+b"\x00"*12+b"\xf3\x00"

class Stage(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.workspace=Path(self.temp.name)/"stage"
        self.root=self.workspace/"rootfs"
        self.boot=self.workspace/"bootfs"
        self.factory=self.workspace/"factory"
        for p in (self.root,self.boot,self.factory):p.mkdir(parents=True)
        self.put(self.workspace/"stage.json",json.dumps(MANIFEST).encode())
        for name,val in {
            "etc/init.d/S01fs":b"mount -t vfat /dev/mmcblk0p1 /boot",
            "etc/init.d/S50sshd":b"/usr/bin/ssh-keygen -A",
            "etc/init.d/S95nanokvm":b"echo value > /device_key",
            "opt/bezvpn/bez-gateway":ELF,
            "opt/bezvpn/xray":ELF,
            "opt/bezvpn/service":b"/opt/bezvpn/bez-keeper run",
            "etc/passwd":b"factory accounts",
            "etc/shadow":b"synthetic factory auth only",
            "etc/group":b"factory groups",
            "etc/hostname":b"factory hostname",
            "etc/hosts":b"factory hosts",
            "etc/resolv.conf":b"factory resolver",
            "root/.ssh/authorized_keys":b"fictional admin public template",
            "root/.ssh/admin.pub":b"fictional admin public",
            "etc/ssh/sshd_config":b"base sshd template",
        }.items():self.put(self.root/name,val)
        for name in ("passwd","shadow","group","hostname","hosts","resolv.conf"):
            self.put(self.factory/"etc"/name,(self.root/"etc"/name).read_bytes())
        (self.root/"opt/bezvpn/bez-keeper").symlink_to("bez-gateway")
        (self.root/"etc/init.d/S99bezvpn").symlink_to("/opt/bezvpn/service")
        self.put(self.boot/"bootloader.fixture",b"base boot")
        self.generated=[
            self.root/"opt/bezvpn/settings.json", self.root/"opt/bezvpn/stored.json",
            self.root/"opt/bezvpn/config.next.new",self.root/"opt/bezvpn.last/settings.new",
            self.root/"etc/ssh/ssh_host_ed25519_key",self.root/"etc/ssh/ssh_host_ed25519_key.pub",
            self.root/"device_key",self.root/"root/.ssh/id_ed25519",
            self.root/"root/.ssh/known_hosts",self.root/"etc/machine-id",
            self.root/"var/lib/misc/udhcpd.wlan0.leases",self.root/"etc/resolv.conf.dhcp",
            self.root/"var/lib/tailscale/tailscaled.state",self.root/"etc/kvm/server.yaml",
            self.root/"etc/kvm/pwd",self.root/"etc/nanokvm-reverse-ssh/device_key",
            self.root/"etc/bezvpn-enroll/subscription",self.root/"etc/bezvpn-enroll/device-id",
            self.boot/"hostname",self.boot/"eth.nodhcp",self.boot/"wifi.pass",
        ]
        for p in self.generated:self.put(p,b"fake-per-device-content")
    def tearDown(self):self.temp.cleanup()
    def put(self,p,data):
        p.parent.mkdir(parents=True,exist_ok=True)
        p.write_bytes(data)
    def run_tool(self,*args,workspace=None):
        return subprocess.run([sys.executable,str(TOOL),"--workspace",str(workspace or self.workspace),*args],capture_output=True,text=True)
    def assert_refusal(self,r):
        self.assertNotEqual(r.returncode,0,r.stdout+r.stderr)
        self.assertTrue(self.generated[0].exists())
        self.assertNotIn("fake-per-device-content",r.stdout+r.stderr)
    def test_dry_run_and_apply_preserve_base_and_admin(self):
        r=self.run_tool()
        self.assertEqual(r.returncode,0,r.stderr)
        self.assertTrue(all(p.exists() for p in self.generated))
        self.assertNotIn("fake-per-device-content",r.stdout+r.stderr)
        self.assertNotEqual(self.run_tool("--check").returncode,0)
        r=self.run_tool("--apply")
        self.assertEqual(r.returncode,0,r.stdout+r.stderr)
        self.assertFalse(any(p.exists() for p in self.generated))
        self.assertFalse(os.path.lexists(self.root/"etc/init.d/S99bezvpn"))
        for p in ("opt/bezvpn/bez-gateway","opt/bezvpn/xray","opt/bezvpn/service","opt/bezvpn/bez-keeper","root/.ssh/authorized_keys","root/.ssh/admin.pub","etc/ssh/sshd_config","etc/shadow"):
            self.assertTrue((self.root/p).exists(),p)
        self.assertTrue((self.boot/"bootloader.fixture").exists())
        self.assertEqual(self.run_tool("--check").returncode,0)
        self.assertEqual(self.run_tool("--apply").returncode,0)
    def test_unknown_target_and_device_or_active_root_refused(self):
        self.put(self.workspace/"stage.json",b"{}")
        self.assert_refusal(self.run_tool("--apply"))
        self.assert_refusal(self.run_tool("--apply",workspace=Path("/")))
        self.assert_refusal(self.run_tool("--apply",workspace=Path("/dev/null")))
    def test_unknown_app_file_and_changed_factory_auth_refused(self):
        self.put(self.root/"opt/bezvpn/unknown-secret",b"fake")
        self.assert_refusal(self.run_tool("--apply"))
        (self.root/"opt/bezvpn/unknown-secret").unlink()
        self.put(self.root/"etc/shadow",b"fake donor password hash")
        self.assert_refusal(self.run_tool("--apply"))
    def test_symlink_hardlink_and_unexpected_activation_refused_before_delete(self):
        outside=Path(self.temp.name)/"outside"
        outside.write_bytes(b"untouched")
        target=self.generated[-1]
        target.unlink();target.symlink_to(outside)
        self.assert_refusal(self.run_tool("--apply"))
        self.assertEqual(outside.read_bytes(),b"untouched")
        target.unlink();os.link(outside,target)
        self.assert_refusal(self.run_tool("--apply"))
        target.unlink();self.put(target,b"fake")
        link=self.root/"etc/init.d/S99bezvpn"
        link.unlink();link.symlink_to(outside)
        self.assert_refusal(self.run_tool("--apply"))
    def test_mounted_layout_detection(self):
        # No mount operation; parse synthetic mountinfo and refuse exact nested mount.
        sys.path.insert(0,str(HERE))
        from sanitize import assert_unmounted
        p=str(self.root).replace(" ","\\040")
        with self.assertRaises(ValueError):
            assert_unmounted(self.workspace,f"1 0 0:1 / {p} rw - ext4 /dev/fake rw\n")
    def test_unknown_workspace_data_and_pending_lock_refused(self):
        self.put(self.workspace/"datafs"/"private",b"fake")
        self.assert_refusal(self.run_tool("--apply"))
        (self.workspace/"datafs"/"private").unlink()
        (self.root/"etc/bezvpn-enroll/.lock").mkdir()
        self.assert_refusal(self.run_tool("--apply"))
    def test_clean_package_layout_accepted_without_installed_home(self):
        # Remove generated home after first cleanup, retain trusted package.
        self.assertEqual(self.run_tool("--apply").returncode,0)
        home=self.root/"opt/bezvpn"
        package=self.root/"opt/bezvpn-package"
        package.mkdir()
        for name in ("bez-gateway","xray"):(home/name).rename(package/name)
        (home/"service").unlink()
        (home/"bez-keeper").unlink()
        home.rmdir()
        r=self.run_tool("--check")
        self.assertEqual(r.returncode,0)
        self.assertIn("package-only-not-enrolled",r.stdout)
    def test_common_package_acceptance_and_license_only_no_personal_files(self):
        self.assertEqual(self.run_tool("--apply").returncode,0)
        home=self.root/"opt/bezvpn"
        package=self.root/"opt/bezvpn-package"
        package.mkdir()
        for name in ("bez-gateway","xray"):(home/name).rename(package/name)
        (home/"service").unlink()
        (home/"bez-keeper").unlink()
        home.rmdir()
        archive=self.root/"root/bezvpn-nanokvm-0.1.1"
        for folder in (package,archive):
            self.put(folder/"LICENSE.xray",b"fictional public license")
            self.put(folder/"acceptance.sh",b"#!/bin/sh\nexit 0\n")
            (folder/"acceptance.sh").chmod(0o755)
            (folder/"LICENSE.xray").chmod(0o644)
        # Exact new public pin is accepted only if it matches each staged
        # executable. The protected source helpers are package-local.
        import hashlib
        self.put(archive/"bez-gateway",ELF)
        (archive/"bez-gateway").chmod(0o755)
        for folder in (package,archive):
            pin=hashlib.sha256((folder/"bez-gateway").read_bytes()).hexdigest().encode()+b"\n"
            self.put(folder/"protected-metadata.sha256",pin)
            (folder/"protected-metadata.sha256").chmod(0o644)
        self.put(package/"protected-metadata.sh",b"# reviewed fixture helper\n")
        (package/"protected-metadata.sh").chmod(0o644)
        self.put(package/"stock-firstboot-guard-lib.sh",b"# reviewed fixture guard\n")
        (package/"stock-firstboot-guard-lib.sh").chmod(0o600)
        result=self.run_tool("--check")
        self.assertEqual(result.returncode,0,result.stdout+result.stderr)
        self.assertIn("package-only-not-enrolled",result.stdout)
        original=(package/"protected-metadata.sha256").read_bytes()
        (package/"protected-metadata.sha256").write_bytes(b"0"*64+b"\n")
        self.assertNotEqual(self.run_tool("--check").returncode,0)
        (package/"protected-metadata.sha256").write_bytes(original)
        (package/"protected-metadata.sha256").unlink()
        self.assertNotEqual(self.run_tool("--check").returncode,0)
        self.put(package/"protected-metadata.sha256",original)
        (package/"protected-metadata.sha256").chmod(0o644)
        self.put(package/"subscription",b"synthetic-personal-file")
        result=self.run_tool("--check")
        self.assertNotEqual(result.returncode,0)
        self.assertNotIn("synthetic-personal-file",result.stdout+result.stderr)
        (package/"subscription").unlink()
        (archive/"acceptance.sh").chmod(0o666)
        self.assertNotEqual(self.run_tool("--check").returncode,0)

    def test_bad_arch_and_symlink_parent_refused(self):
        app=self.root/"opt/bezvpn/bez-gateway"
        self.put(app,b"wrong architecture")
        self.assert_refusal(self.run_tool("--apply"))
        self.put(app,ELF)
        outside=Path(self.temp.name)/"external-dir"
        outside.mkdir()
        (outside/"ssh_host_rsa_key").write_bytes(b"untouched")
        ssh=self.root/"etc/ssh"
        for p in ssh.iterdir():p.unlink()
        ssh.rmdir()
        ssh.symlink_to(outside,target_is_directory=True)
        self.assert_refusal(self.run_tool("--apply"))
        self.assertEqual((outside/"ssh_host_rsa_key").read_bytes(),b"untouched")
    def test_known_var_run_alias_confined_to_stage(self):
        (self.root/"var/run").symlink_to("../run")
        pid=self.root/"run/bezvpn.pid"
        self.put(pid,b"fake")
        r=self.run_tool("--apply")
        self.assertEqual(r.returncode,0,r.stderr)
        self.assertFalse(pid.exists())
        self.assertTrue((self.root/"var/run").is_symlink())

if __name__=="__main__":unittest.main()
