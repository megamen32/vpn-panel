import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('geo_stage', ROOT / 'scripts/stage-geo-relay-ingress.py')
geo = importlib.util.module_from_spec(spec)
spec.loader.exec_module(geo)
routes = json.loads((ROOT / 'deploy/public-ingress/topology.json').read_text())['routes']

def fixture():
    blocks = [b'global\n    maxconn 10\npeers cluster\n    peer one 127.0.0.1:1234\n']
    for backend, (ident, port) in geo.EXPECTED.items():
        blocks.append(f'backend {backend}\n    mode tcp\n    server {ident} 10.77.0.12:{port} check inter 5s fall 2 rise 1\n    option tcp-check\n'.encode())
    blocks.append(b'backend unrelated\n    server native 127.0.0.1:1\n')
    return b''.join(blocks)

class StageTests(unittest.TestCase):
    def test_exact_rewrite_only_servers_and_idempotent(self):
        original = fixture()
        candidate, counts = geo.rewrite(original, routes)
        self.assertEqual(len(counts), 5)
        self.assertEqual(candidate.count(b'10.77.0.11:'), 5)
        self.assertEqual(candidate.count(b'10.77.0.40:'), 5)
        self.assertEqual(geo.rewrite(candidate, routes)[0], candidate)
        reverse = candidate
        for backend, (ident, port) in geo.EXPECTED.items():
            primary = f'    server {ident} 10.77.0.11:{port} check inter 5s fall 2 rise 1\n'.encode()
            backup = f'    server {ident}-backup 10.77.0.40:{port} check inter 5s fall 2 rise 1 backup\n'.encode()
            old = f'    server {ident} 10.77.0.12:{port} check inter 5s fall 2 rise 1\n'.encode()
            reverse = reverse.replace(primary + backup, old)
        self.assertEqual(reverse, original)

    def test_missing_duplicate_and_foreign_server_fail(self):
        original = fixture()
        with self.assertRaises(ValueError):
            geo.rewrite(original.replace(b'backend be_smart_de', b'backend missing'), routes)
        with self.assertRaises(ValueError):
            geo.rewrite(original + b'backend be_smart_de\n', routes)
        with self.assertRaises(ValueError):
            geo.rewrite(original.replace(b'server smart-de-relay ', b'server foreign '), routes)
        with self.assertRaises(ValueError):
            geo.rewrite(original.replace(b'    mode tcp\n', b'    server extra 127.0.0.1:4\n    mode tcp\n', 1), routes)

    def test_cas_rejects_drift(self):
        geo.require_cas(geo.sha(b'original'), b'original')
        with self.assertRaises(ValueError):
            geo.require_cas(geo.sha(b'original'), b'changed')

if __name__ == '__main__':
    unittest.main()
