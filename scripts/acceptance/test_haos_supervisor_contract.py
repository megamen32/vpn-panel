import re
import struct
import unittest

from haos_supervisor_contract import (
    LAB_IMAGE, app_container_name, check_transition, sandbox_options, serial_result_pattern, serial_start_pattern, smart_git_route, store_config,
    supervisor_current, fixture_dns_answer,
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

    def test_synthetic_upstream_returns_one_transaction_scoped_documentation_address(self):
        question = bytes.fromhex("076578616d706c6503636f6d0000010001")
        query = bytes.fromhex("123401000001000000000000") + question
        response = fixture_dns_answer(query)
        self.assertEqual(struct.unpack_from("!6H", response), (0x1234, 0x8180, 1, 1, 0, 0))
        self.assertEqual(response[12:12 + len(question)], question)
        self.assertEqual(response[-4:], bytes([198, 51, 100, 27]))
        self.assertIsNone(fixture_dns_answer(query[:12]))
        self.assertIsNone(fixture_dns_answer(query[:-4] + bytes.fromhex("001c0001")))

    def test_fixture_has_no_dependency_on_external_dns_upstream(self):
        options = {"direct_dns_host": "9.9.9.11", "direct_dns_port": 53, "fallback_dns_enabled": True}
        result = sandbox_options({"options": options})
        self.assertEqual(result["options"], {
            "direct_dns_host": "10.0.2.2", "direct_dns_port": 15353, "fallback_dns_enabled": False,
        })
        self.assertEqual(options["direct_dns_host"], "9.9.9.11")

    def test_command_receipt_omits_prior_interactive_prompt_for_exact_digest(self):
        image = "sha256:" + "1" * 64
        output = f"# printf echo\\n\r\n__HAOS_BEGIN_123abc\r\r\n{image}\r\r\n__HAOS_123abc_0\r\n# "
        begin = re.search(serial_start_pattern("123abc"), output)
        end = re.search(serial_result_pattern("123abc"), output[begin.end():])
        self.assertEqual(output[begin.end():begin.end() + end.start()].strip(), image)

    def test_native_current_supervisor_uses_app_container_prefix(self):
        slug = "bca33843_bezrabotnyi_transparent_smart_edge"
        self.assertEqual(app_container_name(slug), "app_" + slug)
        for malformed in ["", "a; true", "a b"]:
            with self.assertRaises(ValueError):
                app_container_name(malformed)
