import importlib.util
import pathlib
import unittest

path = pathlib.Path(__file__).resolve().parents[1] / "scripts" / "regional-relay-host.py"
spec = importlib.util.spec_from_file_location("relay_host", path)
relay = importlib.util.module_from_spec(spec)
spec.loader.exec_module(relay)


class RelayApiTest(unittest.TestCase):
    def test_api_is_unix_socket_and_preserves_other_config(self):
        config = {
            "inbounds": [
                {"tag": tag, "port": port, "protocol": "vless", "settings": {"clients": []},
                 "streamSettings": {"security": "reality"}}
                for tag, port in relay.ROUTES.items()
            ],
            "outbounds": [{"tag": "block", "protocol": "blackhole"}],
            "routing": {"rules": [{"type": "field", "inboundTag": ["fi-helsinki-relay"], "outboundTag": "fi"}]},
        }
        node = relay.NODES["server-44"]
        without_api = relay.prepare(config, {**node, "api_dir": None})
        with_api = relay.prepare(config, node)
        api = with_api["inbounds"].pop()
        self.assertEqual(api["listen"], "/run/pilot-api/control.sock")
        self.assertNotIn("port", api)
        self.assertEqual(with_api["routing"]["rules"].pop(0)["outboundTag"], "pilot-api")
        self.assertEqual(with_api.pop("api")["tag"], "pilot-api")
        with_api.pop("stats")
        with_api.pop("policy")
        self.assertEqual(with_api, without_api)


if __name__ == "__main__":
    unittest.main()
