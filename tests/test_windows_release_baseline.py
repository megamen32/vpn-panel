import hashlib
import json
import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zipfile

spec = importlib.util.spec_from_file_location("baseline", Path(__file__).parents[1] / "scripts/ci/windows-release-baseline.py")
baseline = importlib.util.module_from_spec(spec)
spec.loader.exec_module(baseline)


class BaselineTest(unittest.TestCase):
    def test_pins_are_independent_of_archive_claims(self):
        args = baseline.attestation_args(Path("candidate.zip"), "1"*40)
        for flag, expected in {
            "--signer-workflow": "megamen32/vpn-panel/.github/workflows/acceptance-windows-release-baseline.yml",
            "--signer-digest": "1"*40,
            "--source-digest": "1"*40,
            "--source-ref": "refs/heads/acceptance/windows-release-baseline",
            "--repo": "megamen32/vpn-panel",
        }.items():
            self.assertEqual(args[args.index(flag)+1], expected)
        cert_identity_flags = {"--cert-identity", "--cert-identity-regex",
                               "--signer-repo", "--signer-workflow"}
        self.assertEqual(cert_identity_flags.intersection(args), {"--signer-workflow"})
        self.assertIn("--deny-self-hosted-runners", args)
        with self.assertRaises(ValueError):
            baseline.attestation_args(Path("candidate.zip"), "")

    def test_bad_attestation_cannot_unpack_or_write(self):
        with tempfile.TemporaryDirectory() as work:
            dest = Path(work)/"candidate"
            archive = Path(work)/"bundle.zip"
            with zipfile.ZipFile(archive, "w") as out:
                out.writestr("../unsafe.exe", "untrusted")
            with patch.object(baseline, "verify_archive", side_effect=ValueError("not attested")),                  patch.object(baseline.zipfile, "ZipFile", side_effect=AssertionError("read before trust")):
                with self.assertRaisesRegex(ValueError, "not attested"):
                    baseline.restore(archive,dest,"1"*40,{})
            self.assertFalse(dest.exists())

    def test_attestation_does_not_override_exact_release_identity(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            runtime = root/"runtime"
            runtime.mkdir()
            for exe in baseline.EXECUTABLES:
                (runtime/exe).write_bytes(exe.encode())
            receipt = {"sourceCommit":"2"*40,"platform":"windows-arm64","version":"1.0.0"}
            (runtime/baseline.MANIFEST).write_text(json.dumps({
                **receipt, "schema":"bez.runtime.v1",
                "artifacts": {exe[:-4]: {"bytes":len(exe), "sha256":hashlib.sha256(exe.encode()).hexdigest()}
                              for exe in baseline.EXECUTABLES},
            }))
            archive = root/"baseline.zip"
            baseline.package(runtime,archive,receipt)
            with patch.object(baseline,"verify_archive"):
                dest = root/"restored"
                with self.assertRaisesRegex(ValueError,"build receipt mismatch"):
                    baseline.restore(archive,dest,"1"*40,dict(receipt,sourceCommit="3"*40))
                self.assertFalse(dest.exists())
                baseline.restore(archive,dest,"1"*40,receipt)
                self.assertEqual((dest/baseline.EXECUTABLES[0]).read_bytes(),baseline.EXECUTABLES[0].encode())

class DispatchEnrollmentTests(unittest.TestCase):
    def test_owner_dispatch_supplies_ephemeral_pins_only_on_qualification_ref(self):
        workflow = (Path(__file__).resolve().parents[1]
                    / ".github/workflows/bez-native-windows.yml").read_text()
        header = workflow.split("\npermissions:", 1)[0]
        self.assertIn("release_baseline_run:", header)
        self.assertIn("release_baseline_publisher:", header)
        self.assertEqual(header.count("default: ''"), 2)
        step = workflow.split("id: attested-baseline", 1)[1].split(
            "- name: Build genuine upgrade baseline", 1)[0]
        for condition in ("github.event_name == 'workflow_dispatch'",
                          "github.actor == 'megamen32'",
                          "github.triggering_actor == 'megamen32'",
                          "github.event.repository.private == false",
                          "github.ref == 'refs/heads/acceptance/windows-release-baseline'"):
            self.assertIn(condition, step)
        self.assertIn("${{ inputs.release_baseline_run }}", step)
        self.assertIn("${{ inputs.release_baseline_publisher }}", step)
        self.assertNotIn("vars.", step)
        self.assertNotIn("github.sha", step)

    def test_publisher_fetch_uses_same_stable_toolchain_as_cold_consumer(self):
        workflows = Path(__file__).resolve().parents[1] / ".github/workflows"
        producer = (workflows / "acceptance-windows-release-baseline.yml").read_text()
        consumer = (workflows / "bez-native-windows.yml").read_text()
        native = consumer.split("\n  native:\n", 1)[1]
        self.assertIn("RUSTUP_TOOLCHAIN: stable", native)
        self.assertIn("RUSTUP_TOOLCHAIN: stable", producer)
        self.assertLess(producer.index("rustup update stable --no-self-update"),
                        producer.index("cargo fetch --locked"))

    def test_verifier_error_reports_only_a_bounded_public_reason(self):
        for message, reason in [
            ("unknown flag: --signer-digest\nSecret token and local path", "unsupported_cli"),
            ("HTTP 403: Resource not accessible by integration\nSecret", "github_access"),
            ("GitHub lookup returned no attestations\nSecret", "no_attestation"),
            ("certificate identity does not match\nSecret", "verification_rejected"),
            ("arbitrary content: Private value", "verifier_error"),
        ]:
            with self.subTest(reason=reason):
                self.assertEqual(baseline.verification_failure_reason(message), reason)
