"""Run with BEZ_PANEL_BIN pointing at the built Rust binary."""
import fcntl
import http.server
import json
import os
from pathlib import Path
import subprocess
import tempfile
import threading
import unittest

ROOT = Path(__file__).resolve().parents[3]
RUST = 'bez-panel-server.service'
OLD = 'autovpnallowip.service'


class Callers(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.config = self.root / 'secure.json'
        self.calls = self.root / 'calls'
        self.env = dict(PATH=f'{self.root}:/usr/bin:/bin', DATABASE_URL='fixture',
                        WORKING_STATE_FILE=str(self.root / 'state'),
                        VPN_PANEL_SECURE_CONFIG=str(self.config))
        for name, body in [('sudo', 'exec "$@"'), ('systemctl', 'echo "$@" >> calls'), ('psql', 'exit 0')]:
            path = self.root / name
            path.write_text('#!/bin/sh\n' + body)
            path.chmod(0o700)
        self.result = self.root / 'run.json'
        self.result.write_text(json.dumps(dict(runId='fixture', target={}, profile='test', summary={},
                                               endpoints=[dict(endpoint='smart-de-relay', eligible=True)])))

    def invoke(self, *args):
        return subprocess.check_output(args, cwd=self.root, env=self.env, text=True)

    def test_registry(self):
        binary = Path(os.environ['BEZ_PANEL_BIN']).resolve()
        fleet = {key: dict(endpoint=key, address='origin', domain='example.test', vpsId=key)
                 for key in ('vpn2', 'vusa', 'finland')}
        fleet['vpn2']['clientRoute'] = dict(address='relay', port=24444, via='finland')
        (self.root / 'deploy').mkdir()
        (self.root / 'deploy/vpn-fleet.json').write_text(json.dumps(fleet))
        original = json.dumps(dict(nodes=[dict(id=k, query=dict(extra='private')) for k in [*fleet, 'other']]))
        self.config.write_text(original)
        self.config.chmod(0o640)
        cmd = [binary, 'reconcile-vps-registry', '--restart']
        report = self.invoke(*cmd)
        self.assertNotIn('private', report)
        self.assertEqual(json.loads(report)['changes'][0]['via'], 'finland')
        self.assertEqual(self.config.read_text(), original)
        self.assertFalse(self.calls.exists())
        self.invoke(*cmd, '--apply')
        self.invoke(*cmd, '--apply')
        nodes = json.loads(self.config.read_text())['nodes']
        self.assertEqual((nodes[0]['address'], nodes[0]['port']), ('relay', 24444))
        self.assertEqual(nodes[0]['query'], dict(extra='private', sni='example.test'))
        self.assertEqual(nodes[-1], json.loads(original)['nodes'][-1])
        backup, = self.root.glob('secure.json.bak-vps-registry-*')
        self.assertEqual(backup.read_text(), original)
        for path in (backup, self.config):
            self.assertEqual(path.stat().st_mode & 0o777, 0o640)
        self.assertEqual(self.calls.read_text(), f'restart {RUST}\n')
        self.config.write_text(original)
        self.env['VPN_PANEL_SERVICE'] = OLD
        self.invoke(*cmd, '--apply')
        self.assertEqual(self.calls.read_text().splitlines()[-1], 'restart ' + OLD)

        self.config.write_text('{"nodes":[]}')
        with self.assertRaises(subprocess.CalledProcessError):
            self.invoke(*cmd, '--apply')
        self.assertEqual(self.config.read_text(), '{"nodes":[]}')
        self.assertEqual(len(self.calls.read_text().splitlines()), 2)

    def test_linked_store(self):
        store = self.root / 'secure-store'
        store.mkdir()
        target = store / 'secure.json'
        self.config.symlink_to(target.relative_to(self.root))
        fleet = {key: dict(endpoint=key, address='origin', domain='example.test', vpsId=key)
                 for key in ('vpn2', 'vusa', 'finland')}
        (self.root / 'deploy').mkdir()
        (self.root / 'deploy/vpn-fleet.json').write_text(json.dumps(fleet))
        original = json.dumps(dict(nodes=[dict(id=k) for k in fleet]))
        target.write_text(original)
        cmd = [Path(os.environ['BEZ_PANEL_BIN']).resolve(), 'reconcile-vps-registry', '--apply', '--restart']
        with (store / 'secure.json.lock').open('w') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            with self.assertRaises(subprocess.CalledProcessError):
                self.invoke(*cmd)
            self.assertFalse(self.calls.exists())
            self.assertEqual(target.read_text(), original)
        self.invoke(*cmd)
        self.assertTrue(self.config.is_symlink())
        self.assertEqual(json.loads(target.read_text())['nodes'][0]['address'], 'origin')
        backup, = store.glob('secure.json.bak-vps-registry-*')
        self.assertEqual(backup.read_text(), original)
        self.assertEqual(self.calls.read_text(), f'restart {RUST}\n')

    def test_health(self):
        self.invoke('python3', ROOT/'scripts/apply-endpoint-health.py', self.result, '--apply-profiles')
        self.assertEqual(self.calls.read_text(), f'restart {RUST}\n')

    def test_reality(self):
        script = (ROOT/'scripts/deploy-reality-443.sh').read_text().rsplit('\nmain "$@"', 1)[0]
        script = script.replace('/etc/vpn-panel/secure.json', str(self.config))
        self.config.write_text('{"nodes":[{"id":"de-direct"}]}')
        self.invoke('bash', '-c', script + '\nSECURE_JSON=$VPN_PANEL_SECURE_CONFIG; apply_success 443')
        self.assertEqual(self.calls.read_text(), f'restart {RUST}\n')

        self.env['VPN_PANEL_SERVICE'] = OLD
        self.invoke('bash', '-c', script + '\nSECURE_JSON=$VPN_PANEL_SECURE_CONFIG; ssh_vpn2() { :; }; do_rollback')
        self.assertEqual(self.calls.read_text().splitlines(), ['restart ' + RUST, 'restart ' + OLD])
        self.assertEqual(json.loads(self.config.read_text())['nodes'][0]['port'], 23443)

        self.config.rename(self.root / 'target')
        self.config.symlink_to('target')
        with self.assertRaises(subprocess.CalledProcessError):
            self.invoke('bash', '-c', script + '\napply_success 443')
        self.assertEqual(json.loads(self.config.read_text())['nodes'][0]['port'], 23443)

    def test_http(self):
        events = []

        class Receiver(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                events.append((self.path, self.headers['Authorization'],
                               json.loads(self.rfile.read(int(self.headers['Content-Length'])))['type']))
                self.send_response(204)
                self.end_headers()

        path = '/api/telemetry/vpn-tests/events'
        with http.server.HTTPServer(('127.0.0.1', 0), Receiver) as server:
            self.env.update(LOCAL_TELEMETRY_URL=f'http://127.0.0.1:{server.server_port}{path}',
                            TELEMETRY_API_KEY='fixture')
            thread = threading.Thread(target=server.serve_forever)
            thread.start()
            try:
                self.invoke('python3', ROOT/'vpn-testing/record-artifact.py', self.result)
            finally:
                server.shutdown()
                thread.join()
        self.assertEqual(events, [(path, 'Bearer fixture', t) for t in ('endpoint_finished', 'run_finished')])
        self.assertIn('127.0.0.1:30139' + path, (ROOT/'vpn-testing/record-artifact.py').read_text())


if __name__ == '__main__':
    unittest.main()
