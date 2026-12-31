"""Offline black-box NanoKVM acceptance fixtures. No network or device."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

SCRIPT = Path(__file__).with_name("acceptance.sh")
GATEWAY = "192.0.2.1"
ROUTED = "routed.fixture.invalid"
DIRECT = "ordinary.fixture.invalid"

class Acceptance(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.proc = self.root / "proc"
        self.bin = self.root / "bin"
        self.bin.mkdir()
        if os.environ.get("BEZ_TEST_BUSYBOX") == "1":
            for applet in ("awk", "tr", "readlink", "cat", "dirname"):
                (self.bin / applet).symlink_to("/usr/bin/busybox")
        (self.proc / "net").mkdir(parents=True)
        (self.proc / "sys/kernel/random").mkdir(parents=True)
        (self.proc / "sys/kernel/random/boot_id").write_text("11111111-2222-3333-4444-555555555555\n")
        (self.proc / "meminfo").write_text("MemTotal: 125000 kB\nMemAvailable: 60000 kB\n")
        for pid, name in [(101, "xray"), (102, "bez-keeper")]:
            (self.proc / str(pid) / "fd").mkdir(parents=True)
            (self.proc / str(pid) / "stat").write_text(f"{pid} ({name}) S 1 1 1 0 0 0\n")
        self.socket("tcp", 53, "0A", 5001, 101)
        self.socket("udp", 53, "07", 5002, 101)
        self.socket("tcp", 443, "0A", 5003, 101)
        self.cmd("pidof", """case "$1" in xray) echo 101;; bez-keeper) echo 102;; *) exit 1;; esac""")
        self.cmd("timeout", 'shift; exec "$@"')
        self.cmd("nslookup", """echo nslookup >> "$PROBE_LOG"
echo "Server: 192.0.2.1"
echo "Address: 192.0.2.1:53"
if [ "$1" = routed.fixture.invalid ]; then
 echo "Name: ${ROUTED_NAME:-$1}"
 echo "Address: ${ROUTED_ANSWER:-192.0.2.1}"
 [ "${ROUTED_IPV6:-0}" != 1 ] || echo "Address: 2001:db8::1"
else
 echo "Name: $1"
 echo "Address 1: 198.51.100.2"
fi""")
        self.cmd("curl", """printf '%s\n' "$*" >> "$PROBE_LOG"
case "$*" in *https://*) [ "${FAIL_TLS:-0}" = 0 ] || exit 35; if [ "${DROP_SOCKET:-0}" = 1 ]; then rm "$BEZ_ACCEPTANCE_TEST_PROC_ROOT/101/fd/5003"; fi; echo 204;; *http://*) echo 302;; *) exit 1;; esac""")
        self.log = self.root / "probes"
        self.env = dict(os.environ, PATH=str(self.bin)+":"+os.environ["PATH"],
                        BEZ_ACCEPTANCE_TEST_PROC_ROOT=str(self.proc), PROBE_LOG=str(self.log))
    def socket(self, proto, port, state, inode, pid):
        path = self.proc / "net" / proto
        with path.open("a") as out:
            out.write(f"1: 010200C0:{port:04X} 00000000:0000 {state} 0:0 00:0 0 0 0 {inode} 1 0\n")
        (self.proc / str(pid) / "fd" / str(inode)).symlink_to(f"socket:[{inode}]")
    def cmd(self, name, body):
        path = self.bin / name
        path.write_text("#!/bin/sh\n"+body+"\n")
        path.chmod(0o755)
    def run_check(self, *args, **env):
        shell = (["/usr/bin/busybox", "sh"] if os.environ.get("BEZ_TEST_BUSYBOX") == "1" else ["sh"])
        return subprocess.run([*shell,str(SCRIPT),"--gateway",GATEWAY,*args],
                              env=dict(self.env, **env), text=True, capture_output=True)
    def probe(self, *args, **env):
        return self.run_check("--probe","--routed-host",ROUTED,"--direct-host",DIRECT,*args,**env)
    def test_static_only_never_claims_vpn_or_probes(self):
        r=self.run_check()
        self.assertEqual(r.returncode,2,r.stderr+r.stdout)
        self.assertIn("evidence=fixture",r.stdout)
        self.assertIn("memory_available_kib=60000",r.stdout)
        self.assertIn("xray_443=PASS",r.stdout)
        self.assertIn("result=UNVERIFIED",r.stdout)
        self.assertFalse(self.log.exists())
    def test_explicit_dns_and_verified_tls_http_pass(self):
        r=self.probe()
        self.assertEqual(r.returncode,0,r.stderr+r.stdout)
        self.assertIn("dns_routed=PASS",r.stdout)
        self.assertIn("https_routed=PASS",r.stdout)
        self.assertIn("http_direct=PASS",r.stdout)
        self.assertIn("result=PASS",r.stdout)
        commands=self.log.read_text()
        self.assertIn("--resolve routed.fixture.invalid:443:192.0.2.1",commands)
        self.assertIn("--resolve ordinary.fixture.invalid:80:198.51.100.2",commands)
        self.assertNotIn("--insecure",commands)
        self.assertNotIn(" -k ",commands)
    def test_dns_alive_but_tls_failure_is_not_working(self):
        r=self.probe(FAIL_TLS="1")
        self.assertEqual(r.returncode,1,r.stderr+r.stdout)
        self.assertIn("dns_routed=PASS",r.stdout)
        self.assertIn("https_routed=FAIL",r.stdout)
        self.assertIn("result=FAIL",r.stdout)
    def test_missing_curl_reports_dns_but_not_vpn_pass(self):
        (self.bin/"curl").unlink()
        r=self.probe()
        self.assertEqual(r.returncode,2,r.stderr+r.stdout)
        self.assertIn("dns_routed=PASS",r.stdout)
        self.assertIn("https_routed=UNVERIFIED",r.stdout)
        self.assertIn("http_direct=UNVERIFIED",r.stdout)
        self.assertNotIn("https://",self.log.read_text())
    def test_socket_owner_disappears_during_successful_probe(self):
        r=self.probe(DROP_SOCKET="1")
        self.assertEqual(r.returncode,1,r.stderr+r.stdout)
        self.assertIn("https_routed=PASS",r.stdout)
        self.assertIn("xray_after_probe=FAIL",r.stdout)
        self.assertIn("result=FAIL",r.stdout)
    def test_wrong_listener_owner_refuses_before_probe(self):
        (self.proc/"101/fd/5003").unlink()
        (self.proc/"102/fd/5003").symlink_to("socket:[5003]")
        r=self.probe()
        self.assertEqual(r.returncode,1,r.stderr+r.stdout)
        self.assertIn("xray_443=FAIL",r.stdout)
        self.assertFalse(self.log.exists())
    def test_wrong_dns_answer_does_not_probe_https(self):
        r=self.probe(ROUTED_ANSWER="198.51.100.77")
        self.assertEqual(r.returncode,1,r.stderr+r.stdout)
        self.assertIn("dns_routed=FAIL",r.stdout)
        self.assertNotIn("https://",self.log.read_text())
    def test_wrong_name_or_mixed_ipv6_answer_cannot_be_routed_pass(self):
        for env in ({"ROUTED_NAME":"wrong.fixture.invalid"},{"ROUTED_IPV6":"1"}):
            self.log.unlink(missing_ok=True)
            r=self.probe(**env)
            self.assertEqual(r.returncode,1,r.stderr+r.stdout)
            self.assertIn("dns_routed=FAIL",r.stdout)
            self.assertNotIn("https://",self.log.read_text())
    def test_reboot_reconnect_supplied_evidence_and_low_memory(self):
        r=self.probe("--before-boot-id","aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee","--before-result","FAIL")
        self.assertEqual(r.returncode,0,r.stderr+r.stdout)
        self.assertIn("reboot=CHANGED",r.stdout)
        self.assertIn("reconnect=RECOVERED_FROM_SUPPLIED_FAILURE",r.stdout)
        r=self.probe("--before-boot-id","11111111-2222-3333-4444-555555555555")
        self.assertEqual(r.returncode,1,r.stderr+r.stdout)
        self.assertIn("reboot=UNCHANGED",r.stdout)
        r=self.run_check("--min-available-kib","60001")
        self.assertEqual(r.returncode,1,r.stderr+r.stdout)
        self.assertIn("memory=FAIL",r.stdout)
    def test_reject_url_secret_and_missing_memory(self):
        r=self.run_check("--probe","--routed-host","https://user:secret@fixture.invalid","--direct-host",DIRECT)
        self.assertEqual(r.returncode,64,r.stderr+r.stdout)
        self.assertNotIn("secret",r.stderr+r.stdout)
        self.assertFalse(self.log.exists())
        (self.proc/"meminfo").write_text("MemFree: 1 kB\n")
        r=self.run_check()
        self.assertEqual(r.returncode,2,r.stderr+r.stdout)
        self.assertIn("memory=UNVERIFIED",r.stdout)

if __name__=="__main__":
    unittest.main()
