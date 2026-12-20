import unittest

from haos_supervisor_contract import (
    LAB_IMAGE, check_transition, serial_result_pattern, smart_git_route, store_config, supervisor_current,
)

REV = "27c1b65ad9913f61c9dda0e969c65293387a5880"
REGISTRY = "registry.bezvpn.test/vpn-panel-haos-smart-edge"
SOURCE = 'name: Lab\nversion: "0.1.41"\nimage: "ghcr.io/megamen32/vpn-panel-haos-smart-edge"\n'


class Contract(unittest.TestCase):
    def test_change_only_image_for_lab(self):
        self.assertEqual(store_config(SOURCE, "0.1.41"), SOURCE.replace("ghcr.io/megamen32/vpn-panel-haos-smart-edge", REGISTRY))

    def test_add_image_when_context_has_no_image(self):
        self.assertIn(f'image: "{REGISTRY}"', store_config(SOURCE.split("image:")[0], "0.1.41"))

    def test_wrong_version_or_unexpected_image_fail_closed(self):
        for source in [SOURCE.replace("0.1.41", "0.1.40"), SOURCE.replace("ghcr.io", "other.invalid"),
                       SOURCE + 'image: "other.invalid/image"\n']:
            with self.subTest(source=source), self.assertRaises(ValueError):
                store_config(source, "0.1.41")

    def test_transition_requires_running_baseline_and_candidate(self):
        before = {"version": "0.1.40", "state": "started", "options": {"dns_port": 1053}}
        after = {"version": "0.1.41", "state": "started", "options": {"dns_port": 1053}}
        check_transition(before, after, REV, REV, True, True)
        for args in [(after, after, REV, REV, True, True), (before, after, REV, "0" * 40, True, True),
                     (before, after, REV, REV, True, False), (before, after, REV, REV, False, True),
                     (before, {**after, "state": "stopped"}, REV, REV, True, True),
                     (before, {**after, "options": {"dns_port": 53}}, REV, REV, True, True)]:
            with self.subTest(args=args), self.assertRaises(ValueError):
                check_transition(*args)

    def test_guest_serial_accepts_qemu_cr_cr_lf_and_rejects_an_echo(self):
        pattern = serial_result_pattern("123abc")
        self.assertRegex("\r\n__HAOS_123abc_0\r\r\n", pattern)
        self.assertRegex("\n__HAOS_123abc_1\n", pattern)
        self.assertNotRegex("printf '\\n__HAOS_123abc_%s\\n'", pattern)

    def test_store_waits_for_current_healthy_supervisor_with_known_versions(self):
        ready = {"healthy": True, "update_available": False, "version": "2026.12.1", "version_latest": "2026.12.1"}
        self.assertTrue(supervisor_current(ready))
        for proposed in [{**ready, "update_available": True}, {**ready, "healthy": False},
                         {**ready, "version": "2026.6.1"}, {**ready, "version_latest": None}, {}]:
            self.assertFalse(supervisor_current(proposed))

    def test_lab_registry_key_is_a_supervisor_valid_hostname_without_port(self):
        # Supervisor SCHEMA_DOCKER_REGISTRY uses this host-only grammar.
        host = LAB_IMAGE.split("/")[0]
        self.assertRegex(host, r"^([a-z0-9]+(-[a-z0-9]+)*\.)+[a-z]{2,}$")
        self.assertEqual(host, "registry.bezvpn.test")

    def test_smart_git_only_allows_read_only_store_clone_requests(self):
        for method, url in [
            ("GET", "/store/.git/info/refs?service=git-upload-pack"),
            ("POST", "/store/.git/git-upload-pack"),
        ]:
            self.assertIsNotNone(smart_git_route(method, url))
        for method, url in [
            ("GET", "/store/.git/info/refs?service=git-receive-pack"),
            ("POST", "/store/.git/git-receive-pack"),
            ("GET", "/outside/.git/info/refs?service=git-upload-pack"),
            ("GET", "/store/.git/../data"),
            ("POST", "/store/.git/git-upload-pack?mock=true"),
        ]:
            self.assertIsNone(smart_git_route(method, url))
