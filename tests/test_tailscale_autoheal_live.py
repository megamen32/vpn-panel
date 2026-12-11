import copy
import os
import tempfile
import importlib.util
from pathlib import Path
import unittest

SCRIPT = Path(__file__).parents[1] / "scripts/tailscale-autoheal-live.py"
spec = importlib.util.spec_from_file_location("tailscale_autoheal_live", SCRIPT)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


def fixture():
    return {
        "inbounds": [{"tag": "smart-us-relay", "settings": {"clients": [{"id": "dummy"}]}}],
        "outbounds": [
            {"tag": "to-de-httpupgrade", "protocol": "vless",
             "settings": {"vnext": [{"address": "192.0.2.15", "users": [{"id": "de"}]}]},
             "streamSettings": {"security": "tls", "tlsSettings": {"serverName": "vpn2.example.com"}}},
            {"tag": "to-us-cdn2", "protocol": "vless",
             "settings": {"vnext": [{"address": "us-cdn2.example.net", "users": [{"id": "us"}]}]},
             "streamSettings": {"security": "tls", "tlsSettings": {"serverName": "vusa.example.com"}}},
            {"tag": "to-us-proxy5-auto", "protocol": "socks", "settings": {"servers": [{"address": "127.0.0.1", "port": 21180}]}},
            {"tag": "direct-ru", "protocol": "freedom"},
        ],
        "routing": {
            "balancers": [{"tag": "de-auto", "selector": ["to-de-httpupgrade"], "fallbackTag": "to-de-httpupgrade"},
                          {"tag": "us-auto", "selector": ["to-us-cdn2"], "fallbackTag": "to-us-cdn2"}],
            "rules": [{"inboundTag": ["smart-us-relay"], "outboundTag": "to-us-proxy5-auto"},
                      {"inboundTag": ["smart-de-relay"], "ip": ["geoip:ru"], "outboundTag": "direct-ru"}] * 4,
        },
        "observatory": {"subjectSelector": ["to-de-httpupgrade", "to-us-cdn2"]},
    }


class TestPatch(unittest.TestCase):
    def test_same_vps_egress_and_security_preserved(self):
        baseline = fixture()
        result = module.patch_xray(baseline, {"de": "100.64.77.11", "us": "100.64.77.12"})
        self.assertEqual(baseline, fixture(), "input must not be mutated")
        self.assertEqual(result["inbounds"], baseline["inbounds"])
        self.assertEqual(result["routing"]["rules"], baseline["routing"]["rules"])
        self.assertIn("to-us-proxy5-auto", [x["tag"] for x in result["outbounds"]])
        for tag, ip, original in [
            ("to-de-httpupgrade-tailnet", "100.64.77.11", "to-de-httpupgrade"),
            ("to-us-cdn2-tailnet", "100.64.77.12", "to-us-cdn2"),
        ]:
            target = next(x for x in result["outbounds"] if x["tag"] == tag)
            public = next(x for x in baseline["outbounds"] if x["tag"] == original)
            self.assertEqual(target["settings"]["vnext"][0]["address"], ip)
            self.assertEqual(target["streamSettings"], public["streamSettings"])
            self.assertEqual(target["settings"]["vnext"][0]["users"], public["settings"]["vnext"][0]["users"])
        self.assertEqual(result["routing"]["balancers"][0]["fallbackTag"], "to-de-httpupgrade-tailnet")
        self.assertEqual(result["routing"]["balancers"][1]["fallbackTag"], "to-us-cdn2-tailnet")

    def test_noop_skips_restart_work(self):
        original = fixture()
        self.assertFalse(module.needs_update(original, original, {}, {}))
        self.assertTrue(module.needs_update(original, {**original, "extra": True}, {}, {}))
        self.assertTrue(module.needs_update(original, original, {}, {"x": 1}))

    def test_protected_config_must_be_service_owned_and_mode_0600(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "secure.json"
            path.write_text("{}")
            os.chmod(path, 0o600)
            self.assertTrue(module.secure_file_accessible_to_service(path, os.getuid()))
            os.chmod(path, 0o640)
            self.assertFalse(module.secure_file_accessible_to_service(path, os.getuid()))
            os.chmod(path, 0o600)
            self.assertFalse(module.secure_file_accessible_to_service(path, os.getuid() + 1))

    def test_idempotence(self):
        pairs = {"de": "100.64.77.11", "us": "100.64.77.12"}
        one = module.patch_xray(fixture(), pairs)
        self.assertEqual(one, module.patch_xray(one, pairs))

    def test_conflicting_existing_tag_refused(self):
        x = fixture()
        x["outbounds"].append({"tag": "to-de-httpupgrade-tailnet", "protocol": "freedom"})
        with self.assertRaisesRegex(ValueError, "conflicting"):
            module.patch_xray(x, {"de": "100.64.77.11"})

    def test_invalid_non_tailnet_refused(self):
        for address in ["10.77.0.11", "192.0.2.15", "100.63.1.1", "100.128.1.1", "100.87.062.22"]:
            with self.subTest(address=address):
                with self.assertRaises(ValueError):
                    module.valid_tailnet_ip(address)

    def test_secure_options_are_scoped(self):
        x = {"server_configs": {"regional-relays": {"proxy5_us_auto_enabled": True}, "ru": {"secret": "untouched"}}}
        c = module.patch_secure(x, {"de": "100.64.77.11", "us": "100.64.77.12"})
        self.assertEqual(x["server_configs"]["regional-relays"], {"proxy5_us_auto_enabled": True})
        self.assertEqual(c["server_configs"]["ru"], x["server_configs"]["ru"])
        self.assertTrue(c["server_configs"]["regional-relays"]["proxy5_us_auto_enabled"])


if __name__ == "__main__":
    unittest.main()
