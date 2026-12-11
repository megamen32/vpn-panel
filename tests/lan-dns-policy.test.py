import importlib.util
from pathlib import Path
import unittest
import subprocess
import tempfile
import json
import sys

spec = importlib.util.spec_from_file_location('lan_policy', Path(__file__).resolve().parents[1] / 'scripts/lan-dns-policy.py')
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)

class ProjectionTest(unittest.TestCase):
    def test_public_dns_and_credentials_are_preserved(self):
        config = dict(udpListen=dict(profile='local'), edgeProfiles=dict(public=dict(ipv4='192.0.2.10'), local=dict(ipv4='192.0.2.15')), sync=dict(token='unchanged'), rules=[dict(text='example.test')])
        result = module.project(config, dict(version=1, edgeIPv4='203.0.113.1'))
        self.assertEqual(result['edgeProfiles']['local']['ipv4'], '203.0.113.1')
        self.assertEqual(result['edgeProfiles']['public'], config['edgeProfiles']['public'])
        self.assertEqual(result['sync'], config['sync'])
        self.assertEqual(result['rules'], config['rules'])
        self.assertEqual(config['edgeProfiles']['local']['ipv4'], '192.0.2.15')
    def test_normalized_policy_is_persisted_for_bootstrap(self):
        source=dict(rules=[dict(id='protected:ua')])
        result=module.project(dict(udpListen=dict(profile='local')),dict(version=1,edgeIPv4='203.0.113.1'),source)
        self.assertEqual(result['rules'],source['rules'])
        result['rules'][0]['id']='changed'
        self.assertEqual(source['rules'][0]['id'],'protected:ua')
    def test_cli_stages_private_candidate_and_refuses_overwrite(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);source=root/'source.json';output=root/'candidate.json'
            source.write_text(json.dumps(dict(udpListen=dict(profile='local'))))
            command=[sys.executable,str(Path(module.__file__)),'--config',str(source),'--output',str(output)]
            first=subprocess.run(command,capture_output=True,text=True)
            self.assertEqual(first.returncode,0,first.stderr)
            self.assertEqual(output.stat().st_mode & 0o777,0o600)
            self.assertNotEqual(subprocess.run(command,capture_output=True).returncode,0)
    def test_public_listener_is_rejected(self):
        with self.assertRaises(ValueError):
            module.project(dict(udpListen=dict(profile='public')), dict(version=1, edgeIPv4='203.0.113.1'))

if __name__ == '__main__':
    unittest.main()
