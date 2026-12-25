import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

path = Path(__file__).resolve().parents[1] / "scripts/tailscale-smart-gateway.py"
spec = importlib.util.spec_from_file_location("tailscale_recovery_routes", path)
adapter = importlib.util.module_from_spec(spec)
spec.loader.exec_module(adapter)


def fixture(path, routes=None, *, phase="active", table=None):
    if routes is None:
        routes = ["192.0.2.0/24", "198.51.100.0/24"]
    if table is None:
        table = {"nftables": []}
    state = {
        "phase": phase, "config": {"expectedHostname": "fixture-host"}, "selfId": "fixture-device",
        "appliedRoutes": ["198.51.100.0/24", "192.0.2.0/24"], "previousRoutes": ["192.0.2.0/24"],
        "tableFingerprint": adapter.table_fingerprint(table),
    }
    system = mock.Mock()
    system.status.return_value = {"Self": {"ID": "fixture-device"}}
    system.hostname.return_value = "fixture-host"
    system.prefs.return_value = {"AdvertiseRoutes": routes}
    system.table_json.return_value = table
    manager = adapter.Gateway(path, system=system)
    return manager, system, state


class RecoveryRouteTest(unittest.TestCase):
    def test_selected_missing_native_worker_refuses_before_nft_observation(self):
        with tempfile.TemporaryDirectory() as directory:
            manager, system, state = fixture(directory)
            with (
                mock.patch.object(manager, "read", return_value=state),
                mock.patch.dict(adapter.os.environ, {"BEZ_TAILSCALE_RECOVERY_ENGINE": str(Path(directory) / "missing")}),
            ):
                with self.assertRaisesRegex(RuntimeError, "Tailscale Rust recovery"):
                    manager.ensure_runtime()
            system.table_json.assert_not_called()
            system.install_rules.assert_not_called()
            system.advertise.assert_not_called()


    @unittest.skipUnless(os.environ.get("BEZ_TAILSCALE_TEST_PLANNER_BIN"), "fixture requires the candidate Rust planner")
    def test_native_allows_only_the_same_multiset_and_sends_only_advertisements(self):
        engine = os.environ["BEZ_TAILSCALE_TEST_PLANNER_BIN"]
        with tempfile.TemporaryDirectory() as directory:
            manager, system, state = fixture(directory)
            with (
                mock.patch.object(manager, "read", return_value=state),
                mock.patch.dict(adapter.os.environ, {"BEZ_TAILSCALE_RECOVERY_ENGINE": engine}),
                mock.patch.object(adapter.subprocess, "run", wraps=adapter.subprocess.run) as record,
            ):
                self.assertEqual(manager.ensure_runtime(), {"restoredRuntime": False})
                self.assertEqual(record.call_count, 2)
                for call in record.call_args_list:
                    self.assertEqual(set(json.loads(call.kwargs["input"])), {"observed", "permitted"})
                system.table_json.reset_mock()
                system.prefs.return_value = {"AdvertiseRoutes": state["appliedRoutes"] + state["previousRoutes"]}
                with self.assertRaisesRegex(RuntimeError, "advertisements changed"):
                    manager.ensure_runtime()
                system.table_json.assert_not_called()
            system.install_rules.assert_not_called()

    @unittest.skipUnless(os.environ.get("BEZ_TAILSCALE_TEST_PLANNER_BIN"), "fixture requires the candidate Rust planner")
    def test_restore_keeps_phase_and_owned_nft_boundaries(self):
        engine = os.environ["BEZ_TAILSCALE_TEST_PLANNER_BIN"]
        for phase, observed, accepted, adverts in (
            ("active", ["192.0.2.0/24"], False, False),
            ("prepared", ["192.0.2.0/24"], True, False),
            ("active", ["192.0.2.0/24", "198.51.100.0/24"], True, True),
        ):
            with self.subTest(phase=phase, observed=observed), tempfile.TemporaryDirectory() as directory:
                manager, system, state = fixture(directory, observed, phase=phase)
                manager.path.write_text("fixture")
                with (
                    mock.patch.object(manager, "read", return_value=state),
                    mock.patch.dict(adapter.os.environ, {"BEZ_TAILSCALE_RECOVERY_ENGINE": engine}),
                ):
                    if accepted:
                        self.assertEqual(manager.restore(), {"restored": True, "changed": True})
                        system.remove_rules.assert_called_once_with()
                        self.assertFalse(manager.path.exists())
                    else:
                        with self.assertRaisesRegex(RuntimeError, "refusing stale restore"):
                            manager.restore()
                        system.table_json.assert_not_called()
                        system.remove_rules.assert_not_called()
                        self.assertTrue(manager.path.exists())
                if adverts:
                    system.advertise.assert_called_once_with(state["previousRoutes"])
                else:
                    system.advertise.assert_not_called()

    @unittest.skipUnless(os.environ.get("BEZ_TAILSCALE_TEST_PLANNER_BIN"), "fixture requires the candidate Rust planner")
    def test_native_does_not_replace_identity_or_nft_checks(self):
        engine = os.environ["BEZ_TAILSCALE_TEST_PLANNER_BIN"]
        with tempfile.TemporaryDirectory() as directory:
            manager, system, state = fixture(directory)
            with (
                mock.patch.object(manager, "read", return_value=state),
                mock.patch.dict(adapter.os.environ, {"BEZ_TAILSCALE_RECOVERY_ENGINE": engine}),
            ):
                system.hostname.return_value = "wrong-host"
                with mock.patch.object(adapter.subprocess, "run") as worker:
                    with self.assertRaisesRegex(RuntimeError, "gateway device identity changed"):
                        manager.ensure_runtime()
                    worker.assert_not_called()
                system.hostname.return_value = "fixture-host"
                system.table_json.return_value = {"nftables": [{"fixture": "unexpected"}]}
                with self.assertRaisesRegex(RuntimeError, "owned nft table is absent or changed"):
                    manager.ensure_runtime()
            system.install_rules.assert_not_called()
            system.remove_rules.assert_not_called()
            system.advertise.assert_not_called()


if __name__ == "__main__":
    unittest.main()
