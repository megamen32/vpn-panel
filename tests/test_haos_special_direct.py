"""The six special SNI routes must never reintroduce the HAProxy100 hop."""
import importlib.util
from pathlib import Path
import sys
import unittest
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'scripts'))
import haos_special_direct as module

class SpecialDirectTest(unittest.TestCase):
    def setUp(self):
        self.raw=(ROOT/'deploy/haos/recovery-haproxy/haproxy.cfg').read_text()
    def test_canonical_is_converged_and_idempotent(self):
        self.assertEqual(module.render(self.raw),self.raw)
        self.assertEqual(self.raw.count(module.NEW_ROUTES),1)
        self.assertEqual(self.raw.count(module.NEW_BACKEND),1)
        self.assertNotIn('be_100_https_special',self.raw)
    def test_exhaustive_different_protocol_backends(self):
        for port in (14245,14246,14247,14248,14249,14278):
            self.assertEqual(self.raw.count('10.77.0.11:'+str(port)),1)
        # Search/FPD/msg/DoH send the untouched binary PROXY-v2 preface,
        # while Gen and TGB remain plain TLS (these reject that preface).
        for port in (14245,14248,14249,14278):
            self.assertIn('10.77.0.11:'+str(port)+' send-proxy-v2 check',self.raw)
        for port in (14246,14247):
            self.assertIn('10.77.0.11:'+str(port)+' check',self.raw)
            self.assertNotIn('10.77.0.11:'+str(port)+' send-proxy',self.raw)
    def test_scoped_replacement_preserves_auth_regions_other_websites(self):
        old=self.raw.replace(module.NEW_ROUTES,module.OLD_ROUTES)
        old=old.replace(module.NEW_BACKEND,module.OLD_BACKEND)
        self.assertEqual(module.render(old),self.raw)
        with self.assertRaises(ValueError):
            module.render(old.replace('be_100_https_special','some_unknown_backend'))
    def test_primary_overlay_never_reintroduces_old_route(self):
        spec=importlib.util.spec_from_file_location('overlay',ROOT/'scripts/haos-primary-overlay.py')
        overlay=importlib.util.module_from_spec(spec);spec.loader.exec_module(overlay)
        got=overlay.render(self.raw,self.raw)
        self.assertEqual(overlay.render(got,self.raw),got)
        self.assertNotIn(':14445',got)
        self.assertIn('public_special',module.OLD_ROUTES)
        self.assertIn('use_backend be_special_gen if special_gen',got)
if __name__=='__main__':
    unittest.main()
