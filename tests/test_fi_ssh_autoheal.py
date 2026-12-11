import importlib.util
import json
import hashlib
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('fi_ssh_renderer', ROOT / 'scripts/render-autoheal-runtime.py')
helper = importlib.util.module_from_spec(spec)
spec.loader.exec_module(helper)
gateway_spec = importlib.util.spec_from_file_location('fi_ssh_gateway', ROOT / 'scripts/proxy5_auto_gateway.py')
gateway = importlib.util.module_from_spec(gateway_spec)
gateway_spec.loader.exec_module(gateway)


def source(count=3):
    return {'outbounds': [{'tag': f'to-fi-test-{i}', 'protocol': 'freedom'} for i in range(count)],
            'inbounds': [], 'routing': {'rules': []}}


class FiSshTests(unittest.TestCase):
    def test_opt_in_adds_existing_socks_without_xray_recursion_and_reserves_port(self):
        original = source(21)
        default = helper.render(original)
        self.assertNotIn('to-fi-ssh-via-us', [x['id'] for x in default['vps-candidates.json']['candidates']])
        files = helper.render(original, fi_ssh_via_us=True)
        candidates = files['vps-candidates.json']['candidates']
        self.assertEqual(candidates[:-1], default['vps-candidates.json']['candidates'])
        self.assertEqual(candidates[-1], {'id': 'to-fi-ssh-via-us', 'country': 'FI',
                                          'socksHost': '127.0.0.1', 'socksPort': 14220})
        self.assertNotIn(14220, [x['port'] for x in files['transports.json']['inbounds']])
        self.assertEqual(files['transports.json'], default['transports.json'])
        self.assertFalse(any(x['tag'] == 'to-fi-ssh-via-us' for x in files['transports.json']['outbounds']))
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'candidates.json'
            path.write_text(json.dumps(files['vps-candidates.json']))
            accepted = gateway.load_vps(str(path))
            self.assertEqual(accepted[-1]['id'], 'to-fi-ssh-via-us')
            self.assertEqual(accepted[-1]['country'], 'FI')

    def test_conflicting_id_or_excess_candidates_are_rejected(self):
        with self.assertRaises(ValueError):
            helper.render({'outbounds': [{'tag': 'to-fi-ssh-via-us', 'protocol': 'freedom'}]}, fi_ssh_via_us=True)
        with self.assertRaises(ValueError):
            helper.render(source(32), fi_ssh_via_us=True)
        collision = source()
        collision['inbounds'] = [{'port': 14220}]
        with self.assertRaisesRegex(ValueError, 'FI SSH candidate conflicts with source'):
            helper.render(collision, fi_ssh_via_us=True)

    def test_cli_manifest_records_opt_in_and_native_xray_validates(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            original = root / 'source.json'
            data = json.dumps(source()).encode()
            original.write_bytes(data)
            original.chmod(0o600)
            staged = root / 'stage'
            result = subprocess.run([sys.executable, str(ROOT / 'scripts/render-autoheal-runtime.py'),
                                     '--source', str(original), '--output-dir', str(staged),
                                     '--stage-routing', '--expected-source-sha256', hashlib.sha256(data).hexdigest(),
                                     '--fi-ssh-via-us'], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            manifest = json.loads((staged / 'manifest.json').read_text())
            self.assertEqual(manifest['existing_socks'], [helper.FI_SSH])
            registry = staged / 'vps-candidates.json'
            self.assertEqual(json.loads(registry.read_text())['candidates'][:-1],
                             helper.render(source())['vps-candidates.json']['candidates'])
            self.assertEqual(manifest['files_sha256'][registry.name], hashlib.sha256(registry.read_bytes()).hexdigest())
            self.assertEqual(gateway.load_vps(str(registry))[-1]['id'], 'to-fi-ssh-via-us')


if __name__ == '__main__':
    unittest.main()
