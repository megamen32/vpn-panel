#!/usr/bin/env python3
"""Fast deployment safety tests: preservation, CAS and rollback. No network."""
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

spec = importlib.util.spec_from_file_location("cdn_deploy", Path(__file__).resolve().parents[1] / "scripts/deploy-vusa-cdn.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

BASE = 'map $ssl_preread_server_name $upstream {\n    vusa.example.com own_https_backend;\n    another.example special_backend;\n    default smart_edge_backend;\n}\n# preserve this comment\n'


class DeploymentSafety(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.p = m.paths(Path(self.tmp.name))
        for key in ("stream", "vhost", "link"):
            self.p[key].parent.mkdir(parents=True, exist_ok=True)
        self.p["stream"].write_text(BASE)
        self.other = self.p["vhost"].parent / "another-site"
        self.other.write_text("unrelated vhost\n")
        self.calls = []
        self.validate = lambda: self.calls.append("validate")
        self.reload = lambda: self.calls.append("reload")

    def test_route_insertion_preserves_unrelated_routes(self):
        result = m.add_sni(BASE)
        self.assertEqual(result.replace("    " + m.HOST + " own_https_backend;\n", ""), BASE)
        self.assertEqual(m.add_sni(result), result)
        with self.assertRaises(RuntimeError):
            m.add_sni(BASE.replace("another.example special_backend;", m.HOST + " foreign_backend;"))

    def test_apply_and_rollback_preserve_existing_files(self):
        result = m.apply(self.p, m.view(self.p), "managed vhost\n", self.validate, self.reload, lambda: None)
        self.assertTrue(self.p["link"].is_symlink())
        self.assertEqual(self.other.read_text(), "unrelated vhost\n")
        backup = Path(result["backup"])
        state = json.loads((backup / "state.json").read_text())
        m.restore(self.p, backup, state, self.validate, self.reload)
        self.assertEqual(self.p["stream"].read_text(), BASE)
        self.assertFalse(self.p["vhost"].exists())
        self.assertFalse(self.p["link"].is_symlink())
        self.assertEqual(self.other.read_text(), "unrelated vhost\n")
        self.assertEqual(state["status"], "rolled_back")

    def test_apply_cas_refuses_foreign_change_without_writes(self):
        expected = m.view(self.p)
        foreign = BASE + "# concurrent owner\n"
        self.p["stream"].write_text(foreign)
        with self.assertRaisesRegex(RuntimeError, "CAS mismatch"):
            m.apply(self.p, expected, "managed\n", self.validate, self.reload, lambda: None)
        self.assertEqual(self.p["stream"].read_text(), foreign)
        self.assertFalse(self.p["vhost"].exists())
        self.assertEqual(self.calls, [])

    def test_failed_probe_rolls_back_all_owned_paths(self):
        def failed():
            raise RuntimeError("consumer failed")
        with self.assertRaisesRegex(RuntimeError, "consumer failed"):
            m.apply(self.p, m.view(self.p), "managed\n", self.validate, self.reload, failed)
        self.assertEqual(self.p["stream"].read_text(), BASE)
        self.assertFalse(self.p["vhost"].exists())
        self.assertFalse(self.p["link"].is_symlink())
        self.assertEqual(self.calls, ["validate", "reload", "validate", "reload"])

    def test_failed_activation_restores_previous_config(self):
        reload_count = 0
        def reload_once_fails():
            nonlocal reload_count
            reload_count += 1
            if reload_count == 1:
                raise RuntimeError("reload failed")
        with self.assertRaisesRegex(RuntimeError, "reload failed"):
            m.apply(self.p, m.view(self.p), "managed\n", self.validate, reload_once_fails, lambda: None)
        self.assertEqual(reload_count, 2)
        self.assertEqual(self.p["stream"].read_text(), BASE)
        self.assertFalse(self.p["vhost"].exists())
        self.assertFalse(self.p["link"].is_symlink())

    def test_readiness_accepts_new_worker_after_transient_old_route(self):
        elapsed = [0.0]
        attempts = []
        def probe(timeout):
            attempts.append(timeout)
            elapsed[0] += 0.05
            if len(attempts) < 3:
                raise RuntimeError("old stream route http=520")
        m.wait_origin_ready(probe, budget=1.0, clock=lambda: elapsed[0],
                            pause=lambda delay: elapsed.__setitem__(0, elapsed[0] + delay))
        self.assertEqual(len(attempts), 3)
        self.assertLess(elapsed[0], 1.0)
        self.assertTrue(all(0 < timeout <= 2 for timeout in attempts))

    def test_permanent_unready_origin_is_bounded_and_rolls_back(self):
        elapsed = [0.0]
        attempts = []
        def probe(timeout):
            attempts.append(timeout)
            elapsed[0] += min(0.1, timeout)
            raise RuntimeError("persistent http=520")
        def ready():
            m.wait_origin_ready(probe, budget=0.5, clock=lambda: elapsed[0],
                                pause=lambda delay: elapsed.__setitem__(0, elapsed[0] + delay))
        with self.assertRaisesRegex(RuntimeError, "before deadline"):
            m.apply(self.p, m.view(self.p), "managed\n", self.validate, self.reload, ready)
        self.assertLessEqual(elapsed[0], 0.5)
        self.assertEqual(len(attempts), 2)
        self.assertEqual(self.p["stream"].read_text(), BASE)
        self.assertFalse(self.p["vhost"].exists())
        self.assertFalse(self.p["link"].is_symlink())
        self.assertEqual(self.other.read_text(), "unrelated vhost\n")
        self.assertEqual(self.calls, ["validate", "reload", "validate", "reload"])

    def test_rollback_cas_preserves_concurrent_edit(self):
        result = m.apply(self.p, m.view(self.p), "managed\n", self.validate, self.reload, lambda: None)
        backup = Path(result["backup"])
        state = json.loads((backup / "state.json").read_text())
        changed = self.p["stream"].read_text() + "# later owner\n"
        self.p["stream"].write_text(changed)
        with self.assertRaisesRegex(RuntimeError, "Rollback CAS mismatch"):
            m.restore(self.p, backup, state, self.validate, self.reload)
        self.assertEqual(self.p["stream"].read_text(), changed)
        self.assertTrue(self.p["link"].is_symlink())
        self.assertEqual(self.p["vhost"].read_text(), "managed\n")


if __name__ == "__main__":
    unittest.main()
