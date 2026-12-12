import importlib.util
import os
import subprocess
from pathlib import Path
import tempfile
import unittest

spec = importlib.util.spec_from_file_location("reload_ingress", Path(__file__).resolve().parents[1] / "scripts/reload-server100-public-ingress.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

BASE = b"global\n    maxconn 64\nfrontend existing\n    bind 10.77.0.11:14445 accept-proxy\n"
STREAM = rb"""map $ssl_preread_server_name $s100_direct443_upstream {
    default 127.0.0.1:8444;
    search.example.com 10.77.0.11:14445;
    dns.example.com 10.77.0.11:14445;
    ~*^[a-z0-9-]+\.dns\.example\.com$ 10.77.0.11:14445;
    dmo.example.com 127.0.0.1:18449;
}
server {
    listen 10.77.0.11:443;
    ssl_preread on;
    proxy_protocol on;
    proxy_pass $s100_direct443_upstream;
    proxy_connect_timeout 5s;
    proxy_timeout 720s;
}
"""

class FakeRuntime:
    def __init__(self, path):
        self.path = path
        self.ident = (10, 100)
        self.old = {(11, 100)}
        self.reloads = 0
        self.fail_validate = False
        self.failure = None

    def master(self):
        return self.ident

    def workers(self, master):
        m.require(master == self.ident, "master changed")
        return {(11 + self.reloads, 100 + self.reloads)}

    def preflight(self, master, rollback):
        return self.old, {m.SPECIAL} | ({m.LANE} if rollback else set())

    def validate(self, path):
        if self.fail_validate:
            raise RuntimeError("invalid candidate")

    def rollback_ready(self):
        pass

    def reload(self):
        self.reloads += 1

    def wait(self, master, old, required, absent):
        if self.failure and self.reloads == 1:
            if self.failure == "timeout":
                raise subprocess.TimeoutExpired("systemctl", 15)
            if self.failure == "foreign":
                self.path.write_bytes(b"foreign config")
            if self.failure == "master":
                self.ident = (99, 99)
            raise RuntimeError("new worker failed")
        return sorted(self.workers(master))


class TransactionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.dir = Path(self.temp.name)
        self.live = self.dir / "haproxy.cfg"
        self.live.write_bytes(BASE)
        self.stream = self.dir / "stream.conf"
        self.stream.write_bytes(STREAM)
        self.runtime = FakeRuntime(self.live)
        self.candidate = m.candidate_for(BASE, STREAM)

    def tx(self, **kw):
        return m.transact(self.live, self.stream, self.candidate, m.digest(BASE), m.digest(self.candidate),
                          self.runtime, self.dir / "receipts", **kw)

    def test_exact_routes_and_trust_before_proxy(self):
        self.assertTrue(self.candidate.startswith(BASE))
        lane = self.candidate[len(BASE):]
        self.assertLess(lane.index(b"reject unless { src 10.77.0.10 }"), lane.index(b"expect-proxy layer4"))
        for address in [m.DEFAULT, m.SPECIAL, m.DMO]:
            self.assertIn(f"server origin {address} send-proxy-v2".encode(), lane)
        self.assertIn(m.DNS_REGEX.encode(), lane)
        self.assertIn(b"timeout server 720s", lane)
        self.assertIn(b"use_backend router_original_dmo if router_dmo_sni", lane)

    def test_unreviewed_map_refused(self):
        with self.assertRaisesRegex(ValueError, "unreviewed"):
            m.candidate_for(BASE, STREAM.replace(b"127.0.0.1:18449", b"127.0.0.1:9999"))

    def test_candidate_cannot_change_existing_bind(self):
        with self.assertRaisesRegex(ValueError, "changes existing"):
            m.check_transition(BASE, self.candidate.replace(b"14445 accept-proxy", b"443 accept-proxy"), STREAM)

    def test_cas_rejects_foreign_revision(self):
        self.live.write_bytes(b"foreign config")
        with self.assertRaisesRegex(ValueError, "CAS"):
            self.tx(apply=True)
        self.assertEqual(self.runtime.reloads, 0)
        self.assertEqual(self.live.read_bytes(), b"foreign config")

    def test_dry_run_no_reload_or_live_change(self):
        self.assertEqual(self.tx()["phase"], "validated")
        self.assertEqual(self.runtime.reloads, 0)
        self.assertEqual(self.live.read_bytes(), BASE)

    def test_invalid_candidate_does_not_swap(self):
        self.runtime.fail_validate = True
        with self.assertRaisesRegex(RuntimeError, "invalid"):
            self.tx(apply=True)
        self.assertEqual(self.runtime.reloads, 0)
        self.assertEqual(self.live.read_bytes(), BASE)

    def test_success_reload_requires_new_worker(self):
        result = self.tx(apply=True)
        self.assertEqual(result["phase"], "accepted")
        self.assertEqual(self.runtime.reloads, 1)
        self.assertEqual(self.live.read_bytes(), self.candidate)
        self.assertEqual(result["new_workers"], [(12, 101)])

    def test_failed_listener_rolls_back(self):
        self.runtime.failure = "listener"
        with self.assertRaisesRegex(RuntimeError, "rolled_back"):
            self.tx(apply=True)
        self.assertEqual(self.runtime.reloads, 2)
        self.assertEqual(self.live.read_bytes(), BASE)

    def test_foreign_revision_never_overwritten(self):
        self.runtime.failure = "foreign"
        with self.assertRaisesRegex(RuntimeError, "reconcile_required"):
            self.tx(apply=True)
        self.assertEqual(self.runtime.reloads, 1)
        self.assertEqual(self.live.read_bytes(), b"foreign config")

    def test_master_change_never_blindly_reloads(self):
        self.runtime.failure = "master"
        with self.assertRaisesRegex(RuntimeError, "reconcile_required"):
            self.tx(apply=True)
        self.assertEqual(self.runtime.reloads, 1)

    def test_unknown_reload_timeout_requires_reconciliation(self):
        self.runtime.failure = "timeout"
        with self.assertRaisesRegex(RuntimeError, "reconcile_required"):
            self.tx(apply=True)
        self.assertEqual(self.runtime.reloads, 1)
        self.assertEqual(self.live.read_bytes(), self.candidate)

    def test_exact_rollback(self):
        self.live.write_bytes(self.candidate)
        result = m.transact(self.live, self.stream, BASE, m.digest(self.candidate), m.digest(BASE),
                            self.runtime, self.dir / "receipts", apply=True, rollback=True)
        self.assertEqual(result["phase"], "accepted")
        self.assertEqual(self.live.read_bytes(), BASE)

if __name__ == "__main__":
    unittest.main()
