import copy
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "deploy/vps-lane"))
from tail_reconcile import BACKUP, CONTROLLER, desired_tail, reconcile

APP = "test-tail-app"
PROFILE = {"mount": "/lane-fixture"}


def app(generation, path):
    return {"Id": str(generation) * 64, "State": {"Running": True, "StartedAt": str(generation)},
            "GraphDriver": {"Data": {"MergedDir": path}}}


def mount(source, destination, writable=False):
    return {"Type": "bind", "Source": source, "Destination": destination, "RW": writable}


class FakeDocker:
    def __init__(self):
        self.rows = {APP: app(2, "/fixture/overlay/new/merged"), CONTROLLER: {
            "Id": "old", "Image": "sha256:fixture", "State": {"Running": False},
            "Mounts": [mount(PROFILE["mount"], "/lane"), mount("/fixture/state", "/state", True),
                       mount("/fixture/overlay/old/merged/run/tailscale", "/tailscale")],
            "Config": {"Entrypoint": ["/lane/controller"], "Env": ["HAOS_TAIL=1", "TEST=kept"],
                       "Labels": {"release": "kept"}},
            "HostConfig": {"NetworkMode": "host", "RestartPolicy": {"Name": "unless-stopped"},
                           "Binds": ["/lane-fixture:/lane:ro", "/fixture/state:/state:rw",
                                     "/fixture/overlay/old/merged/run/tailscale:/tailscale:ro"]},
        }}
        self.actions = []
        self.lose_create_response = False

    def inspect(self, name):
        return copy.deepcopy(self.rows.get(name))

    def action(self, ident, action):
        self.actions.append((ident, action))
        name, row = next((name, row) for name, row in self.rows.items() if row["Id"] == ident)
        if action.startswith("rename?name="):
            dest = action.split("=")[1]
            assert dest not in self.rows
            self.rows[dest] = self.rows.pop(name)
        else:
            row["State"]["Running"] = action == "start"

    def create(self, name, config):
        self.actions.append((name, "create"))
        assert name not in self.rows
        host = config["HostConfig"]
        binds = [value.split(":") for value in host["Binds"]]
        mounts = [mount(source, target, mode == "rw") for source, target, mode in binds]
        mounts.extend(mount(m["Source"], m["Target"], not m["ReadOnly"]) for m in host["Mounts"])
        self.rows[name] = {"Id": f"candidate-{len(self.actions)}", "Image": config["Image"],
                           "State": {"Running": False}, "Config": {
                               k: v for k, v in config.items() if k != "HostConfig"},
                           "Mounts": mounts, "HostConfig": host}
        if self.lose_create_response:
            self.lose_create_response = False
            raise TimeoutError("create committed before timeout")

    def remove(self, ident):
        self.actions.append((ident, "remove"))
        name = next(name for name, row in self.rows.items() if row["Id"] == ident)
        del self.rows[name]


class TailReconcileTest(unittest.TestCase):
    def setUp(self):
        self.docker = FakeDocker()

    def reconcile(self, ready=True):
        return reconcile(self.docker, PROFILE, APP, lambda ident: ready)

    def test_overlay_path_changed_after_reboot(self):
        self.assertEqual(self.reconcile(), "rebound")
        live = self.docker.rows[CONTROLLER]
        self.assertTrue(live["State"]["Running"])
        self.assertEqual(live["Mounts"], [mount(PROFILE["mount"], "/lane"),
                                        mount("/fixture/state", "/state", True),
                                        mount(desired_tail(self.docker.rows[APP])[0], "/tailscale")])
        self.assertEqual(live["Config"]["Env"], ["HAOS_TAIL=1", "TEST=kept"])
        self.assertEqual(live["Image"], "sha256:fixture")
        self.assertEqual(live["Config"]["Labels"]["release"], "kept")
        self.assertNotIn(BACKUP, self.docker.rows)
        actions = self.docker.actions.copy()
        self.assertEqual(self.reconcile(), "running")
        self.assertEqual(self.docker.actions, actions)

    def test_same_overlay_path_new_tailscale_start(self):
        self.reconcile()
        ident = self.docker.rows[CONTROLLER]["Id"]
        self.docker.rows[APP]["State"]["StartedAt"] = "restart"
        self.assertEqual(self.reconcile(), "rebound")
        self.assertNotEqual(self.docker.rows[CONTROLLER]["Id"], ident)

    def test_wait_for_socket_before_mutation(self):
        self.assertEqual(self.reconcile(ready=False), "waiting-for-tailscale")
        self.assertEqual(self.docker.actions, [])

    def test_restart_after_original_was_renamed(self):
        self.docker.action("old", "rename?name=" + BACKUP)
        self.assertEqual(self.reconcile(), "rebound")
        self.assertTrue(self.docker.rows[CONTROLLER]["State"]["Running"])

    def test_foreign_controller_in_reserved_transition(self):
        self.docker.rows[BACKUP] = copy.deepcopy(self.docker.rows[CONTROLLER])
        with self.assertRaisesRegex(RuntimeError, "not owned"):
            self.reconcile()
        self.assertEqual(self.docker.actions, [])

    def test_create_response_lost_then_overlay_changes_again(self):
        self.docker.lose_create_response = True
        with self.assertRaises(TimeoutError):
            self.reconcile()
        self.assertEqual(self.docker.rows[BACKUP]["Id"], "old")
        self.docker.rows[APP] = app(3, "/fixture/overlay/third/merged")
        self.assertEqual(self.reconcile(), "rebound")
        self.assertEqual(self.docker.rows[CONTROLLER]["Mounts"][-1]["Source"],
                         "/fixture/overlay/third/merged/run/tailscale")
        self.assertNotIn(BACKUP, self.docker.rows)


if __name__ == "__main__":
    unittest.main()
