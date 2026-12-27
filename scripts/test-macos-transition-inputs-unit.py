"""Pure synthetic metadata vectors only: no actual packages or installation."""
import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location(
    "gate", Path(__file__).with_name("test-macos-transition-inputs.py")
)
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)


class InputContract(unittest.TestCase):
    def setUp(self):
        self.size = 12
        self.digest = "a" * 64
        self.commit = "b" * 40
        self.row = {
            "schema": "bez.desktop.installer.v1",
            "platform": "macos-arm64",
            "version": "1.4.5",
            "file": gate.expected_name("1.4.5"),
            "size": self.size,
            "sha256": self.digest,
            "sourceCommit": self.commit,
        }

    def test_required_input_cannot_be_omitted(self):
        with self.assertRaises(SystemExit):
            gate.arguments([])

    def test_missing_receipt_rejected(self):
        with self.assertRaises(ValueError):
            gate.validate_receipt("1.4.5", None, self.size, self.digest, self.commit)

    def test_substitution_rejected(self):
        for key, value in {
            "platform": "macos-x64", "version": "1.4.90",
            "file": gate.expected_name("1.4.90"), "size": self.size + 1,
            "sha256": "c" * 64, "sourceCommit": "d" * 40,
            "testBuild": False,
        }.items():
            with self.subTest(key=key), self.assertRaises(ValueError):
                gate.validate_receipt(
                    "1.4.5", self.row | {key: value}, self.size, self.digest, self.commit
                )

    def test_unexpected_observed_bytes_or_name_rejected(self):
        for name, size, digest in (
            (gate.expected_name("1.4.90"), self.size, self.digest),
            (gate.expected_name("1.4.5"), self.size + 1, self.digest),
            (gate.expected_name("1.4.5"), self.size, "c" * 64),
        ):
            with self.subTest(name=name, size=size, digest=digest), self.assertRaises(ValueError):
                gate.validate_observation("1.4.5", name, size, digest, self.size, self.digest)


if __name__ == "__main__":
    unittest.main()
