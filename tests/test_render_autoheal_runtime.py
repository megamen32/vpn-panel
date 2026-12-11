import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[1] / 'scripts/render-autoheal-runtime.py'
spec = importlib.util.spec_from_file_location('autoheal_render', SCRIPT)
helper = importlib.util.module_from_spec(spec)
spec.loader.exec_module(helper)


def fixture():
    return {
        'log': {'loglevel': 'debug', 'access': '/root/foreign-access.log', 'error': '/root/foreign-error.log'},
        'dns': {'servers': ['1.1.1.1']},
        'inbounds': [{'tag': 'smart-us', 'listen': '127.0.0.1', 'port': 19991,
                      'protocol': 'socks', 'settings': {'auth': 'noauth'}}],
        'outbounds': [
            {'tag': 'to-us-a', 'protocol': 'freedom', 'streamSettings': {'sockopt': {'dialerProxy': 'hop-a'}}},
            {'tag': 'hop-a', 'protocol': 'freedom', 'streamSettings': {'sockopt': {'dialerProxy': 'hop-b'}}},
            {'tag': 'hop-b', 'protocol': 'freedom'},
            {'tag': 'to-de-a', 'protocol': 'freedom'},
            {'tag': 'to-fi-a', 'protocol': 'freedom'},
            {'tag': 'to-us-proxy5-auto', 'protocol': 'freedom'},
            {'tag': 'direct-ru', 'protocol': 'freedom'}],
        'routing': {'rules': [
            {'type': 'field', 'inboundTag': ['smart-us'], 'ip': ['geoip:private'], 'outboundTag': 'direct-ru'},
            {'type': 'field', 'inboundTag': ['smart-us'], 'domain': ['geosite:ru-inside'], 'outboundTag': 'direct-ru'},
            {'type': 'field', 'inboundTag': ['smart-us'], 'network': 'tcp,udp', 'balancerTag': 'us-auto'},
            {'type': 'field', 'inboundTag': ['smart-us'], 'network': 'udp', 'outboundTag': 'to-us-a'}],
            'balancers': [{'tag': 'us-auto', 'selector': ['to-us-a']}]}}


class RenderTests(unittest.TestCase):
    def test_dependencies_and_private_candidates(self):
        files = helper.render(fixture())
        child = files['transports.json']
        self.assertEqual(child['dns'], fixture()['dns'])
        self.assertEqual(child['log'], {'loglevel': 'warning'})
        self.assertEqual({x['tag'] for x in child['outbounds']}, {'to-us-a', 'to-de-a', 'to-fi-a', 'hop-a', 'hop-b'})
        self.assertEqual([c['country'] for c in files['vps-candidates.json']['candidates']], ['US', 'DE', 'FI'])
        self.assertEqual([i['port'] for i in child['inbounds']], [21200, 21201, 21202])
        self.assertTrue(all(i['listen'] == '127.0.0.1' for i in child['inbounds']))
        self.assertNotIn('balancers', child['routing'])

    def test_every_vps_gets_uniform_failover_priority(self):
        source = fixture()
        source['outbounds'].extend([
            {'tag': 'to-us-a-tailnet', 'protocol': 'freedom'},
            {'tag': 'to-de-b', 'protocol': 'freedom'},
        ])
        items = helper.render(source)['vps-candidates.json']['candidates']
        tiers = {item['id']: item['failoverTier'] for item in items}
        self.assertEqual(tiers['to-us-a'], 0)
        self.assertEqual(tiers['to-de-a'], 0)
        self.assertEqual(tiers['to-fi-a'], 0)
        self.assertEqual(tiers['to-us-a-tailnet'], 1)
        self.assertEqual(tiers['to-de-b'], 2)

    def test_fi_ssh_dialer_is_only_a_dependency_without_candidate_or_port_shift(self):
        source = fixture()
        baseline = helper.render(source)
        source['outbounds'][4]['streamSettings'] = {'sockopt': {'dialerProxy': 'to-fi-ssh-dialer'}}
        source['outbounds'].insert(0, {'tag': 'to-fi-ssh-dialer', 'protocol': 'socks',
            'settings': {'servers': [{'address': '127.0.0.1', 'port': 14220}]}})
        actual = helper.render(source)
        self.assertEqual(actual['vps-candidates.json'], baseline['vps-candidates.json'])
        self.assertEqual(actual['transports.json']['inbounds'], baseline['transports.json']['inbounds'])
        self.assertEqual(actual['transports.json']['routing'], baseline['transports.json']['routing'])
        tags = [o['tag'] for o in actual['transports.json']['outbounds']]
        self.assertEqual(tags.count('to-fi-ssh-dialer'), 1)
        self.assertLess(tags.index('to-fi-ssh-dialer'), tags.index('to-fi-a'))

    def test_dependency_cycle_and_missing_rejected(self):
        for dependency in ('hop-a', 'missing'):
            source = fixture()
            source['outbounds'][2]['streamSettings'] = {'sockopt': {'dialerProxy': dependency}}
            with self.assertRaises(ValueError):
                helper.render(source)

    def test_relay_preserves_original_rules_and_inbounds(self):
        source = fixture()
        relay = helper.render(source, True)['relay.json']
        self.assertEqual(source['inbounds'], relay['inbounds'])
        rules = relay['routing']['rules']
        self.assertEqual(rules[:2], source['routing']['rules'][:2])
        self.assertEqual(rules[2]['network'], 'tcp')
        self.assertEqual(rules[2]['outboundTag'], 'to-us-geo-auto')
        self.assertEqual(rules[3:], source['routing']['rules'][2:])
        self.assertEqual(fixture(), source)

    def test_restage_excludes_auto_outbounds_and_observatory_selectors(self):
        source = fixture()
        source['observatory'] = {'subjectSelector': ['to-us-', 'to-de-geo-auto', 'to-fi-a']}
        first = helper.render(source, True)
        relay = first['relay.json']
        self.assertEqual(relay['observatory']['subjectSelector'], ['to-us-a', 'to-fi-a'])
        second = helper.render(relay, True)
        self.assertEqual(second['relay.json'], relay)
        self.assertEqual(second['vps-candidates.json'], first['vps-candidates.json'])
        self.assertEqual(second['transports.json'], first['transports.json'])
        self.assertFalse(any(helper.auto_tag(o['tag']) for o in second['transports.json']['outbounds']))

    def test_dependency_on_geo_auto_rejected(self):
        source = fixture()
        source['outbounds'][1]['streamSettings']['sockopt']['dialerProxy'] = 'to-de-geo-auto'
        source['outbounds'].append({'tag': 'to-de-geo-auto', 'protocol': 'socks'})
        with self.assertRaises(ValueError):
            helper.render(source)

    def test_conflicting_existing_auto_outbound_rejected(self):
        source = fixture()
        source['outbounds'].append({'tag': 'to-de-geo-auto', 'protocol': 'freedom'})
        with self.assertRaises(ValueError):
            helper.render(source, True)

    def test_current_smart_us_proxy5_rule_moves_to_geo_without_old_tcp(self):
        source = fixture()
        rules = source['routing']['rules']
        rules[2:3] = [
            {'type': 'field', 'inboundTag': ['smart-us'], 'network': 'tcp', 'outboundTag': 'to-us-proxy5-auto'},
            {'type': 'field', 'inboundTag': ['smart-us'], 'network': 'udp', 'balancerTag': 'us-auto'},
        ]
        first = helper.render(source, True)
        staged = first['relay.json']
        self.assertEqual(staged['routing']['rules'][:2], rules[:2])
        self.assertEqual(staged['routing']['rules'][2], {
            'type': 'field', 'inboundTag': ['smart-us'], 'network': 'tcp', 'outboundTag': 'to-us-geo-auto'})
        self.assertEqual(staged['routing']['rules'][3:], rules[3:])
        self.assertFalse(any(r.get('outboundTag') == 'to-us-proxy5-auto' for r in staged['routing']['rules']))
        self.assertFalse(any(c['id'] == 'to-us-proxy5-auto' for c in first['vps-candidates.json']['candidates']))
        self.assertEqual(helper.render(staged, True)['relay.json'], staged)

    def test_native_xray_and_manifest(self):
        source = fixture()
        # The relay retains its own logs; synthetic inaccessible paths are only
        # used by the separate child-log isolation test above.
        source['log'] = {'loglevel': 'warning'}
        source['routing']['rules'][2].pop('balancerTag')
        source['routing']['rules'][2]['outboundTag'] = 'to-us-a'
        source['routing'].pop('balancers')
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'source.json'
            data = json.dumps(source).encode()
            path.write_bytes(data)
            path.chmod(0o600)
            out = Path(tmp) / 'out'
            cmd = [sys.executable, str(SCRIPT), '--source', str(path), '--output-dir', str(out), '--stage-routing', '--expected-source-sha256', hashlib.sha256(data).hexdigest()]
            result = subprocess.run(cmd, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            manifest = json.loads((out / 'manifest.json').read_text())
            self.assertEqual(manifest['source_sha256'], hashlib.sha256(data).hexdigest())
            for name, value in manifest['files_sha256'].items():
                self.assertEqual(hashlib.sha256((out / name).read_bytes()).hexdigest(), value)
                self.assertEqual((out / name).stat().st_mode & 0o777, 0o600)
            self.assertEqual((out / 'manifest.json').stat().st_mode & 0o777, 0o600)
            self.assertNotEqual(subprocess.run(cmd, capture_output=True).returncode, 0)

    def test_cas_detects_change_before_completion(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / 'source'
            data = json.dumps(fixture()).encode()
            source.write_bytes(data)
            source.chmod(0o600)
            out = Path(tmp) / 'out'
            argv = ['render', '--source', str(source), '--output-dir', str(out), '--stage-routing', '--expected-source-sha256', hashlib.sha256(data).hexdigest()]
            def mutate(*args, **kwargs):
                source.write_bytes(data + b' ')
                return subprocess.CompletedProcess(args, 0)
            with patch.object(sys, 'argv', argv), patch.object(helper.subprocess, 'run', side_effect=mutate):
                self.assertEqual(helper.main(), 1)
            self.assertFalse((out / 'manifest.json').exists())
            self.assertFalse((out / 'relay.json').exists())

    def test_cas_rejects_stale_source_before_creating_artifacts(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / 'source'
            source.write_text(json.dumps(fixture()))
            source.chmod(0o600)
            out = Path(tmp) / 'out'
            result = subprocess.run([sys.executable, str(SCRIPT), '--source', str(source), '--output-dir', str(out), '--stage-routing', '--expected-source-sha256', '0' * 64], capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse(out.exists())


if __name__ == '__main__':
    unittest.main()
