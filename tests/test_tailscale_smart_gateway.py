import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

SOURCE=Path(__file__).resolve().parents[1]/"scripts"/"tailscale-smart-gateway.py"
spec=importlib.util.spec_from_file_location("gateway", SOURCE)
gateway=importlib.util.module_from_spec(spec)
spec.loader.exec_module(gateway)

def config():
    return {"gateway":"100.64.77.10","dnsTarget":"10.77.0.40:2053","tlsTarget":"10.77.0.40:2443",
            "prefixes":["203.0.113.1/32","198.18.0.0/15"],"expectedHostname":"server-44"}
def status():
    return {"BackendState":"Running","Self":{"ID":"self-id","TailscaleIPs":["100.64.77.10"]}}
class Fake:
    def __init__(self):
        self.advertised=["0.0.0.0/0","::/0"]
        self.table=None
        self.actions=[]
        self.fail_advert=False
    def status(self):return status()
    def prefs(self):return {"AdvertiseRoutes":self.advertised[:],"RouteAll":False,"CorpDNS":True}
    def hostname(self):return "server-44"
    def preflight(self,cfg):return None
    def table_json(self):return self.table
    def validate_rules(self,rules):self.actions.append("validate")
    def install_rules(self,rules):
        self.actions.append("install")
        self.table={"nftables":[{"table":{"family":"ip","name":"bez_tailscale_smart","comment":"Bez Tailscale Smart","handle":1}},
                                 {"rule":{"expr":[{"counter":{"packets":1,"bytes":42}},{"text":rules}],"handle":2}}]}
    def remove_rules(self):self.actions.append("remove");self.table=None
    def advertise(self,routes):
        self.actions.append(("advertise",routes[:]))
        if self.fail_advert:raise RuntimeError("simulated advertised route failure")
        self.advertised=routes[:]

class Tests(unittest.TestCase):
    def test_scoped_plan_preserves_other_routes(self):
        plan=gateway.build_plan(config(),{"AdvertiseRoutes":["0.0.0.0/0","::/0","10.0.0.0/24"]},status(),"server-44")
        self.assertIn("10.0.0.0/24",plan["advertiseRoutes"])
        self.assertIn("203.0.113.1/32",plan["advertiseRoutes"])
        self.assertIn('iifname "tailscale0"',plan["rules"])
        self.assertIn("10.77.0.40:2443",plan["rules"])
        self.assertNotIn("flush ruleset",plan["rules"])
        self.assertNotIn("masquerade",plan["rules"])
    def test_default_and_lan_routes_rejected(self):
        for prefixes in [["0.0.0.0/0"],["10.77.0.0/24"],["203.0.113.0/24"]]:
            c=config();c["prefixes"]=prefixes
            with self.assertRaises(ValueError):gateway.build_plan(c,{},status(),"server-44")
    def test_gateway_identity_is_fenced(self):
        with self.assertRaises(ValueError):gateway.build_plan(config(),{},status(),"wrong-host")
        s=status();s["Self"]["TailscaleIPs"]=["100.64.1.1"]
        with self.assertRaises(ValueError):gateway.build_plan(config(),{},s,"server-44")
    def test_remote_targets_rejected(self):
        c=config();c["tlsTarget"]="8.8.8.8:443"
        with self.assertRaises(ValueError):gateway.build_plan(c,{},status(),"server-44")
    def test_semantic_hash_ignores_counter_traffic_and_handles(self):
        a={"nftables":[{"metainfo":{"generation_id":1}},{"rule":{"handle":7,"expr":[{"counter":{"packets":3,"bytes":7}}]}}]}
        b={"nftables":[{"metainfo":{"generation_id":2}},{"rule":{"handle":8,"expr":[{"counter":{"packets":30,"bytes":70}}]}}]}
        self.assertEqual(gateway.table_fingerprint(a),gateway.table_fingerprint(b))
    def test_apply_and_restore_keep_prior_routes(self):
        with tempfile.TemporaryDirectory() as d:
            fake=Fake();manager=gateway.Gateway(Path(d),fake)
            result=manager.apply(config())
            self.assertTrue(result["applied"])
            self.assertIsNotNone(fake.table)
            self.assertIn("203.0.113.1/32",fake.advertised)
            manager.restore()
            self.assertIsNone(fake.table)
            self.assertEqual(fake.advertised,["0.0.0.0/0","::/0"])
            self.assertFalse((Path(d)/"state.json").exists())
    def test_preexisting_table_is_not_replaced(self):
        with tempfile.TemporaryDirectory() as d:
            fake=Fake();fake.table={"foreign":True};manager=gateway.Gateway(Path(d),fake)
            with self.assertRaises(RuntimeError):manager.apply(config())
            self.assertEqual(fake.table,{"foreign":True})
    def test_failed_apply_rolls_back_owned_table(self):
        with tempfile.TemporaryDirectory() as d:
            fake=Fake();fake.fail_advert=True;manager=gateway.Gateway(Path(d),fake)
            with self.assertRaises(RuntimeError):manager.apply(config())
            self.assertIsNone(fake.table)
            self.assertEqual(fake.advertised,["0.0.0.0/0","::/0"])
    def test_restore_refuses_foreign_route_update_before_removing_table(self):
        with tempfile.TemporaryDirectory() as d:
            fake=Fake();manager=gateway.Gateway(Path(d),fake);manager.apply(config())
            fake.advertised.append("192.168.99.0/24")
            with self.assertRaises(RuntimeError):manager.restore()
            self.assertIsNotNone(fake.table)
            self.assertIn("192.168.99.0/24",fake.advertised)
    def test_restore_refuses_foreign_firewall_change(self):
        with tempfile.TemporaryDirectory() as d:
            fake=Fake();manager=gateway.Gateway(Path(d),fake);manager.apply(config())
            fake.table["foreign"]=True
            with self.assertRaises(RuntimeError):manager.restore()
            self.assertIn("203.0.113.1/32",fake.advertised)
    def test_boot_rehydrates_missing_owned_table(self):
        with tempfile.TemporaryDirectory() as d:
            fake=Fake();manager=gateway.Gateway(Path(d),fake);manager.apply(config())
            fake.table=None
            self.assertTrue(manager.ensure_runtime()["restoredRuntime"])
            self.assertIsNotNone(fake.table)
    def test_repeat_apply_is_noop(self):
        with tempfile.TemporaryDirectory() as d:
            fake=Fake();manager=gateway.Gateway(Path(d),fake);manager.apply(config())
            before=list(fake.actions)
            self.assertFalse(manager.apply(config())["changed"])
            self.assertEqual(before,fake.actions)
if __name__=="__main__":unittest.main()
