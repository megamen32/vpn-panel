import copy
import importlib.util
from pathlib import Path
import unittest

path = Path(__file__).resolve().parents[1] / "scripts/apply-regional-relay-client.py"
spec = importlib.util.spec_from_file_location("regional_client", path)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)

class ClientInstallTest(unittest.TestCase):
    def fixtures(self):
        identity = "00000000-0000-4000-8000-000000000001"
        live = {"routing": {"sentinel": ["preserve"]}, "inbounds": [
            {"tag": tag, "protocol": "vless", "settings": {"clients": [{"id": "old", "email": "old", "flow": "xtls-rprx-vision"}]}, "streamSettings": {"private": "unchanged"}}
            for tag in module.TAGS
        ]}
        canonical = copy.deepcopy(live)
        for inbound in canonical["inbounds"]:
            inbound["settings"]["clients"].append({"id": identity, "email": "service", "flow": "xtls-rprx-vision"})
        edge = {"outbounds": [{"tag": tag, "type": "vless", "uuid": identity} for tag in module.LEAF_TAGS]}
        return live, canonical, edge

    def test_only_new_client_is_added_and_repeat_is_noop(self):
        live, canonical, edge = self.fixtures()
        before = copy.deepcopy(live)
        merged, changed = module.merge_client(live, canonical, edge)
        self.assertEqual(live, before)
        self.assertEqual(changed, list(module.TAGS))
        for inbound in merged["inbounds"]:
            self.assertEqual(len(inbound["settings"]["clients"]), 2)
            inbound["settings"]["clients"].pop()
        self.assertEqual(merged, before)
        merged, _ = module.merge_client(live, canonical, edge)
        again, changed = module.merge_client(merged, canonical, edge)
        self.assertEqual(again, merged)
        self.assertEqual(changed, [])

    def test_missing_assignment_is_rejected(self):
        live, canonical, edge = self.fixtures()
        canonical["inbounds"][1]["settings"]["clients"].pop()
        with self.assertRaises(ValueError):
            module.merge_client(live, canonical, edge)

    def test_identity_collision_is_rejected(self):
        live, canonical, edge = self.fixtures()
        live["inbounds"][0]["settings"]["clients"][0]["email"] = "service"
        with self.assertRaises(ValueError):
            module.merge_client(live, canonical, edge)

if __name__ == "__main__":
    unittest.main()
