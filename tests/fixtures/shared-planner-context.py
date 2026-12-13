#!/usr/bin/env python3
"""Exercise exact Git staging and preservation of unexpected local files."""
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("planner_context", ROOT / "scripts/stage-infrastructure-planner.py")
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class ContextTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.repo = self.root / "source"
        self.repo.mkdir()
        self.git("init", "-q")
        self.git("config", "user.name", "Context Fixture")
        self.git("config", "user.email", "fixture@example.invalid")
        hooks = self.root / "empty-fixture-hooks"
        hooks.mkdir()
        self.git("config", "core.hooksPath", str(hooks))
        for name in ("Cargo.toml", "Cargo.lock", "crates/bez-domain/Cargo.toml",
                     "crates/bez-plan/Cargo.toml", "crates/bez-plan/src/main.rs"):
            path = self.repo / MODULE.PREFIX / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("committed " + name + "\n")
        adapter = self.repo / MODULE.ADAPTER
        adapter.parent.mkdir(parents=True)
        adapter.write_text("#!/bin/sh\n# committed boundary\n")
        adapter.chmod(0o755)
        self.git("add", ".")
        self.git("commit", "-qm", "fixture")
        self.sha = self.git("rev-parse", "HEAD").strip()
        self.output = self.root / "build" / "shared-autoheal"

    def git(self, *args):
        return subprocess.run(["git", "-C", str(self.repo), *args], check=True,
                              capture_output=True, text=True, timeout=15).stdout

    def stage(self):
        return MODULE.stage(self.repo, self.sha, self.output)

    def test_exact_commit_ignores_dirty_source_and_preserves_helper_mode(self):
        (self.repo / MODULE.PREFIX / "Cargo.toml").write_text("uncommitted change")
        (self.repo / MODULE.ADAPTER).write_text("uncommitted helper")
        receipt = self.stage()
        self.assertEqual((self.output / "Cargo.toml").read_text(), "committed Cargo.toml\n")
        self.assertIn("committed boundary", (self.output / "plan-adapter.sh").read_text())
        self.assertTrue((self.output / "plan-adapter.sh").stat().st_mode & 0o111)
        self.assertEqual((self.output / ".source-revision").read_text().strip(), self.sha)
        self.assertEqual(self.stage(), receipt)

    def test_replaces_only_unchanged_generated_context(self):
        self.stage()
        (self.repo / MODULE.PREFIX / "Cargo.toml").write_text("second commit\n")
        self.git("add", ".")
        self.git("commit", "-qm", "second")
        self.sha = self.git("rev-parse", "HEAD").strip()
        self.stage()
        self.assertEqual((self.output / "Cargo.toml").read_text(), "second commit\n")
        self.assertEqual(json.loads((self.output / MODULE.MARKER).read_text())["source_revision"], self.sha)

    def test_modified_or_additional_files_are_preserved(self):
        self.stage()
        victim = self.output / "Cargo.toml"
        victim.write_text("valuable local change")
        with self.assertRaises(ValueError):
            self.stage()
        self.assertEqual(victim.read_text(), "valuable local change")
        victim.write_text("committed Cargo.toml\n")
        extra = self.output / "do-not-delete.txt"
        extra.write_text("user data")
        with self.assertRaises(ValueError):
            self.stage()
        self.assertEqual(extra.read_text(), "user data")

    def test_symlink_and_special_file_are_rejected_without_touching_target(self):
        self.stage()
        target = self.root / "external"
        target.write_text("preserve")
        link = self.output / "unexpected-link"
        link.symlink_to(target)
        with self.assertRaises(ValueError):
            self.stage()
        self.assertEqual(target.read_text(), "preserve")
        link.unlink()
        pipe = self.output / "unexpected-pipe"
        os.mkfifo(pipe)
        with self.assertRaises(ValueError):
            self.stage()
        self.assertTrue(pipe.exists())

    def test_unowned_destination_and_missing_core_cannot_be_replaced(self):
        self.output.mkdir(parents=True)
        (self.output / "notes").write_text("preserve")
        with self.assertRaises(ValueError):
            self.stage()
        self.assertEqual((self.output / "notes").read_text(), "preserve")
        self.git("rm", MODULE.ADAPTER)
        self.git("commit", "-qm", "missing helper")
        self.sha = self.git("rev-parse", "HEAD").strip()
        with self.assertRaises(ValueError):
            MODULE.archive_files(self.repo, self.sha)


if __name__ == "__main__":
    unittest.main()
