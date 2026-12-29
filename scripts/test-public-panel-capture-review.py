"""Static tests only; never start a capture or a GitHub workflow."""
import hashlib
import importlib.util
import os
import tempfile
from pathlib import Path
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[1]
BASE = "da18006207065ae154a26cef993ba8ee720e2dc3"
HELPER_SHA = "5eafe853d56ff961ce0df205cc6c4e76f23056206979b89b9c341caaed686410"


class ReviewOnlyCapture(unittest.TestCase):
    def test_existing_normal_public_ci_steps_unchanged(self):
        before = subprocess.check_output(
            ["git", "-C", str(ROOT), "show", f"{BASE}:.github/workflows/ci.yml"],
            text=True,
        )
        after = (ROOT / ".github/workflows/ci.yml").read_text()
        normal, review = after.split("\n  public-parity-review:\n", 1)
        self.assertEqual(normal.split("    steps:\n", 1)[1].strip(),
                         before.split("    steps:\n", 1)[1].strip())
        self.assertIn("branches: [main]", normal)
        self.assertIn("github.event_name == 'workflow_dispatch'", review)
        self.assertIn("inputs.review_public_parity_capture", review)
        self.assertIn("startsWith(github.ref, 'refs/heads/acceptance/')", review)
        self.assertIn("github.event.repository.private == false", review)
        self.assertIn(f"ref: {BASE}", review)
        self.assertEqual(review.count("persist-credentials: false"), 2)
        self.assertNotIn("upload-artifact", review)
        self.assertNotIn("secrets.", review)
        self.assertNotIn("cargo build", review)

    def test_capture_helper_exact_and_rejects_altered_reference(self):
        f = ROOT / "scripts/prepare-panel-parity-capture.py"
        self.assertEqual(hashlib.sha256(f.read_bytes()).hexdigest(), HELPER_SHA)
        spec = importlib.util.spec_from_file_location("helper", f)
        m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(m)
        raw = subprocess.check_output(
            ["git", "-C", str(ROOT), "show", f"{BASE}:tests/panel-parity.test.ts"])
        generated = m.prepare(raw)
        self.assertIn("assert.equal(questions.length, 57)", generated)
        self.assertIn("captured.push(before)", generated)
        self.assertNotIn("await ask(newPort", generated)
        with self.assertRaises(ValueError):
            m.prepare(raw + b"\n")

    def test_isolation_and_no_raw_output_path(self):
        run = (ROOT / "scripts/review-public-panel-capture.sh").read_text()
        for required in (
            "FROM node:22-bookworm-slim@sha256:3f85f6eb",
            "zricethezav/gitleaks:v8.24.3@sha256:5d0147dc",
            "postgresql-15", "docker build --platform linux/amd64",
            "docker run --rm --init --network none", "--cap-drop ALL",
            "--security-opt no-new-privileges=true",
            'source=$review/reference,target=/reference,readonly',
            'source=$review/deps/node_modules,target=/reference/node_modules,readonly',
            'source=$review/$name/db,target=/reference/.tmp',
            'source=$review/$name/output,target=/review', "socket.if_nameindex()",
            'cmp -s "$review/a/output/reference.json" "$review/b/output/reference.json"',
            "env -i", "--redact", "gitleaks_findings", "raw_artifact_published",
        ):
            self.assertIn(required, run)
        self.assertEqual(run.count("git -C \"$baseline\" archive da18006207065ae154a26cef993ba8ee720e2dc3"),2)
        self.assertIn("--tag \"$image\"",run)
        for forbidden in ("--privileged", "--network host", "docker.sock",
                          "--bind / /", 'source=$HOME', "sudo sysctl",
                          "upload-artifact", "gh release", "curl "):
            self.assertNotIn(forbidden, run)
        review=(ROOT/".github/workflows/ci.yml").read_text().split("\n  public-parity-review:\n",1)[1]
        self.assertNotIn("sysctl", review)
        self.assertNotIn("sudo apt", review)
        self.assertIn("docker version", review)

    def test_pinned_scanner_v8243_cli_is_bounded_without_unsupported_flag(self):
        run = (ROOT / "scripts/review-public-panel-capture.sh").read_text()
        scanner = run.split('source=$review/a/output,target=/scan,readonly', 1)[0]
        self.assertIn("timeout 30s docker run --rm --network none", scanner)
        self.assertNotIn("--timeout", run)
        self.assertIn("--exit-code 3", run)
        self.assertIn("--ignore-gitleaks-allow", run)
        self.assertIn("--report-path /report/gitleaks.json", run)
        self.assertIn('> "$review/gitleaks.log" 2>&1', run)
        self.assertNotIn('cat "$review/gitleaks.log"', run)
        self.assertNotIn('tee "$review/gitleaks.log"', run)

    def test_scanner_failure_status_never_exposes_log_or_reaches_clean_summary(self):
        run = (ROOT / "scripts/review-public-panel-capture.sh").read_text()
        scanner = run[run.index("scan_status=0"):run.index('python3 - "$review"')]
        # Exercise only the exact shell gate with an inert timeout stub.
        # No Docker process, capture, secret scan or real source is accessed.
        stub = """
set -eu
timeout() { printf '%s\n' 'SYNTHETIC_LOG_NOT_PUBLIC' >&2; return "$TEST_SCAN_STATUS"; }
"""
        with tempfile.TemporaryDirectory() as tmp:
            for status, marker in ((0,"CLEAN_GATE_REACHED"), (3,"reported findings"),
                                   (124,"timed out"), (137,"timed out"),
                                   (125,"could not start"), (1,"failed (exit 1)")):
                with self.subTest(status=status):
                    result = subprocess.run(
                        ["bash", "-c", stub+scanner+'echo CLEAN_GATE_REACHED\n'],
                        env={**os.environ,"review":tmp,"uid":"1000","gid":"1000",
                             "GITLEAKS_IMAGE":"synthetic","TEST_SCAN_STATUS":str(status)},
                        text=True,capture_output=True,
                    )
                    self.assertEqual(result.returncode, 0 if status==0 else 1)
                    self.assertIn(marker,result.stdout)
                    self.assertNotIn("SYNTHETIC_LOG_NOT_PUBLIC",result.stdout+result.stderr)
                    self.assertEqual("CLEAN_GATE_REACHED" in result.stdout,status==0)



if __name__ == "__main__":
    unittest.main()
