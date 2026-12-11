import importlib.util
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'vpn-testing'))
import unified_runner as runner

spec = importlib.util.spec_from_file_location('android_cellular_probe', ROOT / 'scripts/run-android-cellular-probe.py')
android = importlib.util.module_from_spec(spec)
spec.loader.exec_module(android)


class GeoExitCountryTest(unittest.TestCase):
    def setUp(self):
        self.plan = {'endpointExpectations': {'relay': {'region': 'DE'}},
                     'eligibility': {'requiredGateChecks': ['gate'], 'minimumSiteRatio': 1},
                     'profiles': {'quick': {'stages': ['gate']}}}
        self.entry = {'endpoint': 'relay', 'exitIp': '192.0.2.1',
                      'checks': [{'id': 'gate', 'ok': True}]}

    def test_country_required_and_matches_only_observed_country(self):
        self.assertFalse(runner.endpoint_eligible(self.plan, self.entry, 'quick'))
        for country in ('US', 'XX', '', None):
            self.assertFalse(runner.endpoint_eligible(self.plan, {**self.entry, 'exitCountry': country}, 'quick'))
        self.assertTrue(runner.endpoint_eligible(self.plan, {**self.entry, 'exitCountry': 'DE'}, 'quick'))
        self.assertFalse(runner.endpoint_eligible(self.plan, {**self.entry, 'exitCountry': 'DE', 'exitIp': None}, 'quick'))
        for invalid_ip in (3221225985, [], {}, False):
            self.assertFalse(runner.endpoint_eligible(self.plan, {**self.entry, 'exitCountry': 'DE', 'exitIp': invalid_ip}, 'quick'))
        self.plan['endpointExpectations']['relay']['exitIp'] = '192.0.2.2'
        self.assertFalse(runner.endpoint_eligible(self.plan, {**self.entry, 'exitCountry': 'DE'}, 'quick'))

    def test_trace_via_requested_socks_and_fail_closed(self):
        ok = subprocess.CompletedProcess([], 0, 'ip=192.0.2.5\nloc=DE\n', '')
        with mock.patch.object(runner, '_run', return_value=ok) as run:
            self.assertEqual(runner._exit_trace(11080), ('192.0.2.5', 'DE'))
            self.assertIn('127.0.0.1:11080', run.call_args.args[0])
            self.assertIn('https://www.cloudflare.com/cdn-cgi/trace', run.call_args.args[0])
        for output in ('loc=DE\n', 'ip=192.0.2.5\nloc=XX\n', 'ip=bad\nloc=DE\n', 'ip=192.0.2.5\nloc=DE\nloc=US\n'):
            self.assertEqual(runner.parse_exit_trace(output), (None, None))
        with mock.patch.object(runner, '_run', side_effect=subprocess.TimeoutExpired('curl', 10)):
            self.assertEqual(runner._exit_trace(11080), (None, None))
        with mock.patch.object(runner, '_run', return_value=subprocess.CompletedProcess([], 22, ok.stdout, 'error')):
            self.assertEqual(runner._exit_trace(11080), (None, None))

    def test_runner_stores_trace_and_checks_it_before_sidecar_stops(self):
        entry_checks = [{'id': 'gate', 'ok': True}]
        plan = self.plan
        args = SimpleNamespace(engine='xray', xray_image='xray', singbox_image='singbox', xray_bin=None, mode='native')
        engine = mock.Mock()
        with tempfile.TemporaryDirectory() as directory, \
                mock.patch.object(runner, 'endpoint_config', return_value={}), \
                mock.patch.object(runner, '_start_engine', return_value=engine), \
                mock.patch.object(runner, '_wait_socks'), \
                mock.patch.object(runner, '_http_check', return_value=entry_checks[0]), \
                mock.patch.object(runner, '_exit_trace', return_value=('192.0.2.9', 'DE')) as trace:
            result = runner._run_endpoint(plan, 'quick', [{'id': 'gate'}], {}, 'relay', 0, 11080,
                                          mock.Mock(), 'run', args, Path(directory), mock.Mock())
        trace.assert_called_once_with(11080)
        self.assertEqual((result['exitIp'], result['exitCountry'], result['eligible']), ('192.0.2.9', 'DE', True))
        engine.stop.assert_called_once()

    def test_android_overwrites_stale_country_and_uses_root_socks(self):
        entry = {**self.entry, 'exitCountry': 'US'}
        root = mock.Mock(return_value='ip=192.0.2.9\nloc=DE\n')
        android.measure_exit_country(entry, root, '/data/curl', 11089)
        self.assertEqual((entry['exitIp'], entry['exitCountry']), ('192.0.2.9', 'DE'))
        self.assertIn('--socks5-hostname 127.0.0.1:11089', root.call_args.args[0])
        self.assertIn('https://www.cloudflare.com/cdn-cgi/trace', root.call_args.args[0])
        root.side_effect = RuntimeError('curl failed')
        android.measure_exit_country(entry, root, '/data/curl', 11089)
        self.assertIsNone(entry['exitCountry'])
        self.assertFalse(runner.endpoint_eligible(self.plan, entry, 'quick'))


if __name__ == '__main__':
    unittest.main()
