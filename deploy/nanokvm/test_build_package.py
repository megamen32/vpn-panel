"""Run the actual NanoKVM package command against tiny offline artifacts."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
import zipfile

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]

class PackageCommand(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.deploy = self.root / "deploy/nanokvm"
        self.deploy.mkdir(parents=True)
        for name in ("build.sh", "README.md", "acceptance.sh", "verify_package.py"):
            shutil.copyfile(HERE / name, self.deploy / name)
        crate = self.root / "rust/bez-gateway"
        crate.mkdir(parents=True)
        shutil.copyfile(REPO / "rust/bez-gateway/Cargo.toml", crate / "Cargo.toml")
        self.target = self.root / "cargo-target"
        self.engine = self.root / "engine.zip"
        with zipfile.ZipFile(self.engine, "w") as archive:
            archive.writestr("xray", b"fixture engine\n")
            archive.writestr("LICENSE", b"fixture license\n")
        bin_dir = self.root / "bin"
        bin_dir.mkdir()
        def fake(name, body):
            path = bin_dir / name
            path.write_text("#!/bin/sh\nset -eu\n" + body)
            path.chmod(0o755)
        fake("cargo", 'test "$1" = build\nmkdir -p "$CARGO_TARGET_DIR/riscv64gc-unknown-linux-musl/release"\nprintf gateway > "$CARGO_TARGET_DIR/riscv64gc-unknown-linux-musl/release/bez-gateway"\n')
        fake("curl", 'test "$1" = -fsSL && test "$2" = -o\ncp "$FIXTURE_ENGINE" "$3"\n')
        # Only the download checksum is replaced by the offline fixture.
        # The real sha256sum calculates and independently verifies the release.
        checksum = shutil.which("sha256sum")
        fake("sha256sum", 'if test "$1" = -c; then\n  IFS= read -r line\n  case "$line" in 76ad57b5226476d5fd03f93fdd0dc48d7cf789e8bbb856f7030074e601b845ff\\ *) exit 0;; *) exit 9;; esac\nfi\nexec "' + checksum + '" "$@"\n')
        self.env = dict(os.environ, PATH=str(bin_dir)+os.pathsep+os.environ["PATH"],
                        CARGO_TARGET_DIR=str(self.target), FIXTURE_ENGINE=str(self.engine),
                        SOURCE_DATE_EPOCH="123")
        self.output = self.root / "release"

    def run_build(self):
        return subprocess.run(["sh", str(self.deploy/"build.sh"), str(self.output)],
                              env=self.env, capture_output=True, text=True, timeout=15)

    def test_build_publishes_only_verified_reproducible_package(self):
        result = self.run_build()
        self.assertEqual(result.returncode, 0, result.stdout+result.stderr)
        packages = list(self.output.glob("*.tar.gz"))
        self.assertEqual(len(packages), 1)
        self.assertIn("package=PASS", result.stdout)
        import hashlib,tarfile
        with tarfile.open(packages[0], "r:gz") as archive:
            root = archive.getmembers()[0].name
            pin = archive.extractfile(root + "/protected-metadata.sha256").read()
            gateway = archive.extractfile(root + "/bez-gateway").read()
            self.assertEqual(pin, hashlib.sha256(gateway).hexdigest().encode() + b"\n")
        check = subprocess.run(["python3", str(self.deploy/"verify_package.py"),
                                str(packages[0]), "--mtime", "123"],
                               capture_output=True, text=True)
        self.assertEqual(check.returncode, 0, check.stdout+check.stderr)

    def test_verifier_refusal_never_publishes_or_overwrites(self):
        self.output.mkdir()
        # The test contract preserves the old artifact if verification refuses.
        version = __import__("re").search(r'^version = "([^"]+)"$', (self.root/"rust/bez-gateway/Cargo.toml").read_text(), __import__("re").M)[1]
        package = self.output / f"bezvpn-nanokvm-{version}.tar.gz"
        sidecar = package.with_name(package.name+".sha256")
        package.write_bytes(b"old artifact")
        sidecar.write_bytes(b"old digest")
        (self.deploy/"verify_package.py").write_text("raise SystemExit(19)\n")
        result = self.run_build()
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(package.read_bytes(), b"old artifact")
        self.assertEqual(sidecar.read_bytes(), b"old digest")
        self.assertEqual(sorted(x.name for x in self.output.iterdir()), sorted([package.name,sidecar.name]))

if __name__ == "__main__":
    unittest.main()
