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
