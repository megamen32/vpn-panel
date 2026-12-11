import copy
import importlib.util
import pathlib
import unittest

path = pathlib.Path(__file__).resolve().parents[1] / "scripts" / "regional-relay-host.py"
spec = importlib.util.spec_from_file_location("relay_host", path)
relay = importlib.util.module_from_spec(spec)
spec.loader.exec_module(relay)


def fixture(enabled=False, udp=False):
    rules = []
    for tag in relay.ROUTES:
        if tag.startswith("smart-"):
            for match in ({"ip": ["geoip:private"]}, {"domain": ["geosite:ru-inside"]}, {"ip": ["geoip:ru"]}):
                rules.append({"type": "field", "inboundTag": [tag], **match, "outboundTag": "direct-ru"})
        if "-de-" in tag:
            target = {"outboundTag": "smart-de-httpupgrade-via-aivpn"} if enabled and tag.startswith("smart-") else {"balancerTag": "de-auto"}
            rules.append({"type": "field", "inboundTag": [tag], "network": "tcp,udp", **target})
        elif "-us-" in tag:
            for network, ordinary, smart in (("tcp", "to-us-socks-via-fi", "smart-us-socks-via-aivpn"),
                                             ("udp", "to-us-hysteria2", "smart-us-cdn2-via-aivpn")):
                selected = smart if enabled and tag.startswith("smart-") and (network == "tcp" or udp) else ordinary
                rules.append({"type": "field", "inboundTag": [tag], "network": network, "outboundTag": selected})
        else:
            rules.append({"type": "field", "inboundTag": [tag], "network": "tcp,udp", "outboundTag": "to-fi-hysteria2"})
    config = {
        "inbounds": [{"tag": tag, "port": port, "protocol": "vless", "settings": {"clients": [{"id": "test-client"}]},
                      "streamSettings": {"security": "reality"}} for tag, port in relay.ROUTES.items()],
        "outbounds": [{"tag": tag, "protocol": "test"} for tag in
                      ("to-de-httpupgrade", "to-us-socks-via-fi", "to-us-hysteria2", "to-fi-hysteria2", "direct-ru", "block")],
        "routing": {"rules": rules, "balancers": [{"tag": "de-auto", "selector": ["to-de-httpupgrade"],
                    "fallbackTag": "to-de-httpupgrade", "strategy": {"type": "leastPing"}}]},
        "observatory": {"subjectSelector": ["to-de-httpupgrade"], "probeInterval": "30s"},
    }
    if enabled:
        config["outbounds"].append({"tag": "to-fi-aivpn", "protocol": "socks",
                                    "settings": {"servers": [{"address": "127.0.0.1", "port": 21080}]}})
        for tag in ("smart-de-httpupgrade-via-aivpn", "smart-us-socks-via-aivpn", "smart-us-cdn2-via-aivpn"):
            if udp or tag != "smart-us-cdn2-via-aivpn":
                config["outbounds"].append({"tag": tag, "streamSettings": {"sockopt": {"dialerProxy": "to-fi-aivpn"}}})
    return config


class SmartAivpnProjectionTest(unittest.TestCase):
    def test_projection_restores_country_paths_without_mutation_and_is_idempotent(self):
        baseline = fixture()
        for udp in (False, True):
            enabled = fixture(True, udp)
            before = copy.deepcopy(enabled)
            projected = relay.project_smart_aivpn(enabled)
            self.assertEqual(projected, baseline)
            self.assertEqual(enabled, before)
            self.assertEqual(relay.project_smart_aivpn(projected), projected)
            for node in relay.NODES.values():
                self.assertEqual(relay.prepare(enabled, node), relay.prepare(baseline, node))

    def test_unknown_similar_outbound_survives_but_dependants_of_removed_tags_fail(self):
        independent = {"tag": "smart-de-httpupgrade-via-aivpn-archive", "protocol": "freedom"}
        enabled = fixture(True)
        enabled["outbounds"].append(independent)
        self.assertIn(independent, relay.project_smart_aivpn(enabled)["outbounds"])
        for dependant in (
            {"streamSettings": {"sockopt": {"dialerProxy": "to-fi-aivpn"}}},
            {"proxySettings": {"tag": "to-fi-aivpn"}},
        ):
            with self.subTest(dependant=dependant):
                config = fixture(True)
                config["outbounds"].append({"tag": "unexpected-dependent", **dependant})
                with self.assertRaisesRegex(ValueError, "AIVPN reference"):
                    relay.project_smart_aivpn(config)

    def test_dangling_rules_balancer_fallbacks_and_prefix_selectors_fail_closed(self):
        for mutation in ("rule", "fallback", "selector", "observatory"):
            with self.subTest(mutation=mutation):
                config = fixture(True)
                if mutation == "rule":
                    config["routing"]["rules"].append({"type": "field", "inboundTag": ["unrelated"], "outboundTag": "to-fi-aivpn"})
                elif mutation == "fallback":
                    config["routing"]["balancers"][0]["fallbackTag"] = "smart-de-httpupgrade-via-aivpn"
                elif mutation == "selector":
                    config["routing"]["balancers"][0]["selector"].append("smart-de-")
                else:
                    config["observatory"]["subjectSelector"].append("smart-us-")
                with self.assertRaisesRegex(ValueError, "AIVPN"):
                    relay.project_smart_aivpn(config)

    def test_loopback_21080_is_refused_even_without_known_owned_tags(self):
        for address in ("127.0.0.1", "127.0.0.2", "localhost", "localhost.", "::1", "[::1]"):
            with self.subTest(address=address):
                config = fixture()
                config["outbounds"].append({"tag": "renamed-proxy", "protocol": "socks",
                    "settings": {"servers": [{"address": address, "port": 21080}]}})
                with self.assertRaisesRegex(ValueError, "loopback AIVPN"):
                    relay.project_smart_aivpn(config)
        config = fixture()
        config["outbounds"].append({"tag": "unrelated", "settings": {"servers": [{"address": "192.0.2.50", "port": 21080}]}})
        self.assertEqual(relay.project_smart_aivpn(config), config)

    def test_server100_regional_dialers_cannot_be_copied_to_backup_hosts(self):
        for port in (14220, 21180, 21182, 21184, 21186):
            with self.subTest(port=port):
                config = fixture()
                config["outbounds"].append({"tag": "local-regional-dialer", "protocol": "socks",
                    "settings": {"servers": [{"address": "127.0.0.1", "port": port}]}})
                for node in relay.NODES.values():
                    with self.assertRaisesRegex(ValueError, "loopback regional SOCKS dialers"):
                        relay.prepare(config, node)

    def test_missing_full_udp_or_conditional_full_terminal_cannot_silently_remove_smart_coverage(self):
        for mutation in ("missing_udp", "conditional"):
            with self.subTest(mutation=mutation):
                config = fixture(True, True)
                rule = next(r for r in config["routing"]["rules"] if r["inboundTag"] == ["full-us-relay"] and r.get("network") == "udp")
                if mutation == "missing_udp":
                    config["routing"]["rules"].remove(rule)
                else:
                    rule["domain"] = ["example.test"]
                with self.assertRaisesRegex(ValueError, "Full terminal rules"):
                    relay.project_smart_aivpn(config)


if __name__ == "__main__":
    unittest.main()
