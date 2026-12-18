"""Real Git/export fixtures; no network, publication or product binaries."""
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("desktop_provenance", ROOT / "scripts/verify-desktop-source-provenance.py")
proof = importlib.util.module_from_spec(spec)
spec.loader.exec_module(proof)


class ProvenanceTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="bez-owned-provenance-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.private, self.public = self.root / "canonical", self.root / "export"
        self.private.mkdir()
        self.scans = 0
        # This fixture has no credential rules. The production exporter still
        # imports its existing parser; unexpected use is an error, not a bypass.
        parser = types.SimpleNamespace(ReplaceRule=types.SimpleNamespace(parse=lambda _: self.fail("unexpected credential fixture")))
        self.parser = patch.dict(sys.modules, {"git_private2public": parser})
        self.parser.start()
        self.addCleanup(self.parser.stop)
        self.write(".gitpublic/manifest.json", json.dumps({"version": 1, "target": proof.PUBLIC,
                   "files": ["public.txt", "tool.sh"], "roots": [], "exclude": []}))
        self.write("private/public-replacements.json", '[{"from":"operator.internal","to":"example.invalid"}]')
        self.write("private/credential-replacements.txt", "")
        # The canonical controller is deliberately excluded from public source.
        # Private tests exercise that actual exporter; public tests still commit
        # and execute an owned deterministic exporter, preserving every real-Git
        # provenance assertion without importing private controller files.
        exporter = ROOT / "scripts/export-public.py"
        if not exporter.exists():
            exporter = ROOT / "tests/fixtures/desktop-owned-exporter.py"
        self.write("scripts/export-public.py", exporter.read_text())
        self.write("public.txt", "host=operator.internal\n")
        self.write("tool.sh", "#!/bin/sh\nexit 0\n")
        (self.private / "tool.sh").chmod(0o755)
        self.git(self.private, "init", "-q")
        self.git(self.private, "remote", "add", "origin", "https://github.com/" + proof.CANONICAL + ".git")
        self.commit = self.commit_tree(self.private)
        self.audit, _ = proof.reproduce(self.private, self.commit, self.public, scanner=self.scan)
        self.git(self.public, "init", "-q")
        self.git(self.public, "remote", "add", "public", "https://github.com/" + proof.PUBLIC + ".git")
        self.public_commit = self.commit_tree(self.public)
        self.evidence = self.root / "export-verification"
        self.validation = {"tree_sha256": self.audit["tree_sha256"], "passed": True, "checks": sorted(proof.CHECKS)}
        self.publication = {"source_revision": self.commit, "tree_sha256": self.audit["tree_sha256"],
                            "public_commit": self.public_commit, "public_tree": self.git(self.public, "rev-parse", "HEAD^{tree}"),
                            "public_repository": proof.PUBLIC, "published": True, "public_branch": "acceptance/owned-fixture"}
        self.save_receipts()

    def scan(self, _output, _report):
        self.scans += 1  # Only the external scanner is substituted in unit fixtures.

    def write(self, name, text):
        path = self.private / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)

    def git(self, repo, *args):
        return subprocess.run(["git", "-C", str(repo), "-c", "commit.gpgsign=false", "-c", "user.name=Owned fixture",
                               "-c", "user.email=fixture@example.invalid", *args], capture_output=True,
                              text=True, check=True, timeout=5).stdout.strip()

    def commit_tree(self, repo):
        self.git(repo, "add", "-A")
        self.git(repo, "commit", "-qm", "owned source fixture")
        return self.git(repo, "rev-parse", "HEAD")

    def save_receipts(self):
        for name, value in [("export.json", self.audit), ("validation.json", self.validation), ("publication-state.json", self.publication)]:
            (self.evidence / name).write_text(json.dumps(value))

    def verify(self, scanner=None):
        return proof.verify(self.private, self.commit, self.public, self.root, scanner=scanner or self.scan)

    def update_public_commit(self):
        self.publication.update(public_commit=self.commit_tree(self.public), public_tree=self.git(self.public, "rev-parse", "HEAD^{tree}"))
        self.save_receipts()

    def test_exact_private_export_and_public_git_yield_truthful_mapping(self):
        self.write("public.txt", "dirty private worktree is not source\n")
        result = self.verify()
        self.assertEqual(result["canonicalCommit"], self.commit)
        self.assertEqual(result["publicCommit"], self.public_commit)
        self.assertEqual(result["publicTree"], self.publication["public_tree"])
        self.assertEqual(result["exportReceiptSha256"], hashlib.sha256((self.evidence / "export.json").read_bytes()).hexdigest())
        self.assertEqual((self.public / "public.txt").read_text(), "host=example.invalid\n")
        self.assertEqual(self.scans, 2)

    def test_canonical_export_public_repository_and_validation_mismatches_reject(self):
        for receipt, key, value in [(self.audit, "source_revision", "a" * 40),
                                    (self.audit, "verified", False),
                                    (self.publication, "source_revision", "a" * 40),
                                    (self.publication, "public_commit", self.commit),
                                    (self.publication, "public_tree", "b" * 40),
                                    (self.publication, "public_repository", "different/repository"),
                                    (self.publication, "published", False),
                                    (self.validation, "passed", False),
                                    (self.validation, "checks", ["node-test"])]:
            with self.subTest(key=key, value=value):
                original = copy.deepcopy(receipt[key])
                receipt[key] = value
                self.save_receipts()
                with self.assertRaises((ValueError, RuntimeError)):
                    self.verify()
                receipt[key] = original
                self.save_receipts()

    def test_modified_candidate_is_rejected(self):
        (self.public / "public.txt").write_text("modified after audit\n")
        with self.assertRaisesRegex(ValueError, "candidate changed"):
            self.verify()

    def test_extra_public_git_file_is_not_covered_by_an_audited_subset(self):
        (self.public / "extra.txt").write_text("unaudited\n")
        self.update_public_commit()
        with self.assertRaisesRegex(ValueError, "complete audited inventory"):
            self.verify()

    def test_changed_mode_cannot_hide_behind_unchanged_content_hash(self):
        (self.public / "tool.sh").chmod(0o644)
        self.update_public_commit()
        with self.assertRaisesRegex(ValueError, "does not reproduce"):
            self.verify()

    def test_public_symlink_is_rejected_even_when_target_contents_are_audited(self):
        (self.public / "public.txt").unlink()
        (self.public / "public.txt").symlink_to("tool.sh")
        self.update_public_commit()
        with self.assertRaisesRegex(ValueError, "unsupported file type"):
            self.verify()

    def test_consistent_but_forged_receipts_cannot_substitute_different_source(self):
        (self.public / "public.txt").write_text("different public source\n")
        self.audit["hashes"]["public.txt"] = hashlib.sha256((self.public / "public.txt").read_bytes()).hexdigest()
        tree_hash = hashlib.sha256(json.dumps(self.audit["hashes"], sort_keys=True).encode()).hexdigest()
        for receipt in [self.audit, self.validation, self.publication]:
            receipt["tree_sha256"] = tree_hash
        self.update_public_commit()
        with self.assertRaisesRegex(ValueError, "does not reproduce"):
            self.verify()

    def test_remote_binding_and_receipt_mutation_during_admission_reject(self):
        self.git(self.private, "remote", "set-url", "origin", "https://github.com/different/private.git")
        with self.assertRaisesRegex(ValueError, "canonical Git repository"):
            self.verify()
        self.git(self.private, "remote", "set-url", "origin", "https://github.com/" + proof.CANONICAL + ".git")
        self.git(self.public, "remote", "set-url", "public", "https://github.com/different/public.git")
        with self.assertRaisesRegex(ValueError, "public Git repository"):
            self.verify()
        self.git(self.public, "remote", "set-url", "public", "https://github.com/" + proof.PUBLIC + ".git")
        def mutate(*args):
            self.scan(*args)
            (self.evidence / "validation.json").write_text("{}")
        with self.assertRaisesRegex(ValueError, "evidence changed"):
            self.verify(scanner=mutate)


if __name__ == "__main__":
    unittest.main()
