"""Exercise the actual network wrapper without a remote host or production API."""

import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from threading import Thread
import unittest

ROOT = Path(__file__).resolve().parents[1]


class ArtifactHandoff(unittest.TestCase):
    def test_external_result_is_recorded_and_rejected_handoff_fails(self):
        events = []
        statuses = iter([204, 204, 503])

        class Sink(BaseHTTPRequestHandler):
            def do_POST(self):
                events.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
                self.send_response(next(statuses))
                self.end_headers()

            def log_message(self, *_):
                pass

        with TemporaryDirectory() as tmp, HTTPServer(("localhost", 0), Sink) as sink:
            path = Path(tmp)
            for name, body in {
                "ssh": 'case "$*" in *runner-env.json*) cat >/dev/null;; esac\n',
                "scp": 'case "${@: -2:1}" in *:*/result.json) cp "$FIXTURE" "${@: -1}";; esac\n',
            }.items():
                command = path / name
                command.write_text("#!/usr/bin/env bash\n" + body)
                command.chmod(0o700)
            fixture = path / "fixture.json"
            fixture.write_text(json.dumps({
                "runId": "fixture", "profile": "health", "target": {"id": "fixture"},
                "summary": {}, "endpoints": [{"endpoint": "example", "eligible": True}],
            }))
            plan = path / "plan.json"
            plan.write_text(json.dumps({"testTargets": [{
                "id": "fixture", "runner": "ssh", "sshHost": "example.org",
                "sshPort": 22, "mode": "socks", "engine": "xray",
            }]}))
            run = Thread(target=sink.serve_forever)
            run.start()
            try:
                env = dict(os.environ, PATH=f"{path}:{os.environ['PATH']}", FIXTURE=str(fixture),
                           RESULTS_DIR=str(path / "external results"), VPN_TEST_PLAN=str(plan),
                           VPN_PANEL_SCRIPT_DIR=str(ROOT / "scripts"), VPN_TOKEN="fixture",
                           RENDER_TEST_PLAN="0", REMOTE_TELEMETRY_DISABLED="1",
                           TELEMETRY_API_KEY="fixture",
                           LOCAL_TELEMETRY_URL=f"http://localhost:{sink.server_port}/events")
                cmd = ["bash", str(ROOT / "scripts/run-network-test.sh"), "--profile=health", "--target=fixture"]
                good = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=15)
                self.assertEqual(good.returncode, 0, good.stderr)
                result = Path(good.stdout.strip())
                self.assertTrue(result.is_file())
                self.assertEqual([e["type"] for e in events], ["endpoint_finished", "run_finished"])
                self.assertEqual(events[-1]["payload"]["artifactPath"], str(result))
                rejected = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=15)
                self.assertNotEqual(rejected.returncode, 0)
                self.assertIn("artifact retained", rejected.stderr)
                self.assertEqual(len(list(result.parent.glob("*.json"))), 2)
            finally:
                sink.shutdown()
                run.join()


if __name__ == "__main__":
    unittest.main()
