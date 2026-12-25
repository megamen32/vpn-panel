#!/usr/bin/env python3
"""Exercise the real endpoint report CLI with an inert run file."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

HELPER = Path(__file__).resolve().parents[1] / "scripts/apply-endpoint-health.py"
ENGINE = "BEZ_ENDPOINT_HEALTH_COVERAGE_ENGINE"
REPORT = {
    "endpoints": [{"endpoint": "synthetic-measured", "eligible": True, "checks": []}],
    "endpointSelection": {"catalog": ["synthetic-skipped", "synthetic-measured", "synthetic-absent",
                                      "synthetic-skipped"],
                          "subscriptionAvailable": ["synthetic-skipped", "synthetic-measured"]},
}


class EndpointHealthCoverage(unittest.TestCase):
    def run_report(self, folder, engine=None, run=REPORT, assertion=False):
        result, output = (Path(folder) / name for name in ("run.json", "health.json"))
        result.write_text(json.dumps(run))
        output.write_bytes(b"previous-report")
        env = dict(os.environ, DATABASE_URL="")
        env.pop(ENGINE, None)
        if engine is not None:
            env[ENGINE] = engine
        args = [sys.executable, str(HELPER), str(result), "--health-output", str(output)]
        if assertion:
            args.append("--require-canonical-relays")
        call = subprocess.run(args, env=env, capture_output=True, text=True, timeout=10)
        return call, output.read_bytes()

    def test_selected_missing_native_engine_does_not_replace_report(self):
        with tempfile.TemporaryDirectory() as work:
            result, output = self.run_report(work, str(Path(work) / "missing"))
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(output, b"previous-report")
            self.assertIn("endpoint coverage engine", result.stderr)

    def test_same_report_bytes_and_canonical_assertion(self):
        engine = os.environ.get("BEZ_ENDPOINT_COVERAGE_TEST_PLANNER_BIN")
        if not engine:
            self.skipTest("requires built bez-plan")
        with tempfile.TemporaryDirectory() as work:
            for run in (REPORT, {"endpoints": REPORT["endpoints"]}, {"endpoints": []}):
                legacy, expected = self.run_report(work, run=run)
                native, actual = self.run_report(work, engine, run)
                self.assertEqual((legacy.returncode, legacy.stdout, legacy.stderr, expected),
                                 (native.returncode, native.stdout, native.stderr, actual))
                self.assertEqual(native.returncode, 0)
            result, report = self.run_report(work, engine)
            self.assertEqual(result.returncode, 0)
            self.assertEqual([(x["endpoint"], x["reason"]) for x in json.loads(report)["unmeasured"]], [
                ("synthetic-skipped", "not-selected-for-this-run"),
                ("synthetic-absent", "absent-from-probe-subscription"),
            ])
            result, report = self.run_report(work, str(Path(work) / "missing"), assertion=True)
            self.assertEqual(result.returncode, 3)
            self.assertEqual(report, b"previous-report")

    def test_worker_sees_positional_facts_only(self):
        with tempfile.TemporaryDirectory() as work:
            engine = Path(work) / "fixture-engine"
            marker = Path(work) / "started"
            engine.write_text("#!/usr/bin/env python3\nimport json, sys\nfrom pathlib import Path\n"
                              f"Path({str(marker)!r}).touch()\n"
                              "assert sys.argv[1:] == ['endpoint-health-coverage', '--json']\n"
                              "assert json.load(sys.stdin) == [True, False]\n"
                              "print(json.dumps(['not-selected-for-this-run', 'absent-from-probe-subscription']))\n")
            engine.chmod(0o700)
            result, _ = self.run_report(work, str(engine))
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue(marker.exists())


if __name__ == "__main__":
    unittest.main()
