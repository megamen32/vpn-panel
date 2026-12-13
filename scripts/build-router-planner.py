#!/usr/bin/env python3
"""Build the exact shared core for the existing MIPS32r2 soft-float router.

Use the official OpenWrt 24.10.2 ramips/mt7621 GCC 13.3.0 toolchain. Its archive
SHA-256 is 3f6c218f2405ba34804cab499b4978e42eaed5c8353a7283bf8893eb78137921.
The selected nightly must already include rust-src. This command never changes
the default toolchain or installs host packages. Keep work outside the source.
"""
import argparse
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

TARGET = "mipsel-unknown-linux-musl"


def run(argv, **kwargs):
    return subprocess.run(argv, check=True, **kwargs)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--revision", required=True)
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--rust-toolchain", default="nightly")
    args = parser.parse_args()
    if not re.fullmatch(r"[0-9a-f]{40}", args.revision):
        parser.error("revision must be one exact Git commit")
    if not re.fullmatch(r"[A-Za-z0-9_.-]+", args.rust_toolchain):
        parser.error("invalid toolchain name")
    # The official OpenWrt gcc name is a symlink to a shared wrapper. The
    # wrapper selects its tool from argv[0], so keep the invocation name.
    compiler = args.compiler.absolute()
    compiler.resolve(strict=True)
    if compiler.name != "mipsel-openwrt-linux-musl-gcc" or not compiler.is_file() or not os.access(compiler, os.X_OK):
        parser.error("expected the OpenWrt MIPS little-endian musl GCC compiler")
    ar = compiler.with_name("mipsel-openwrt-linux-musl-ar")
    if not ar.is_file():
        parser.error("toolchain archiver is missing")
    os.umask(0o077)
    work = args.work.absolute()
    if work.is_symlink():
        parser.error("work directory cannot be a symlink")
    work.mkdir(parents=True, mode=0o700, exist_ok=True)
    if work.stat().st_uid != os.getuid():
        parser.error("work directory must belong to the build user")
    with (work / ".build.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        spec = importlib.util.spec_from_file_location("planner_context", Path(__file__).with_name("stage-infrastructure-planner.py"))
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        context = work / "source"
        staged = module.stage(args.source, args.revision, context)
        toolchain = "+" + args.rust_toolchain
        rustc = run(["rustc", toolchain, "--version"], capture_output=True, text=True, timeout=15).stdout.strip()
        gcc = run([str(compiler), "--version"], capture_output=True, text=True, timeout=15).stdout.splitlines()[0]
        machine = run([str(compiler), "-dumpmachine"], capture_output=True, text=True, timeout=15).stdout.strip()
        if "nightly" not in rustc or "13.3.0" not in gcc or machine != "mipsel-openwrt-linux-musl":
            parser.error("expected nightly Rust and the reviewed OpenWrt MIPS GCC 13.3.0 toolchain")
        env = dict(os.environ, BEZ_SOURCE_COMMIT=args.revision, CARGO_BUILD_JOBS="2",
                   CARGO_TARGET_DIR=str(work / "target"),
                   CARGO_TARGET_MIPSEL_UNKNOWN_LINUX_MUSL_LINKER=str(compiler),
                   CC_mipsel_unknown_linux_musl=str(compiler), AR_mipsel_unknown_linux_musl=str(ar),
                   STAGING_DIR=str(compiler.parent.parent),
                   RUSTFLAGS="-C link-self-contained=no -C target-feature=-crt-static")
        run(["cargo", toolchain, "build", "--locked", "-p", "bez-plan", "--profile", "planner",
             "--target", TARGET, "-Z", "build-std=std,panic_abort",
             "-Z", "build-std-features=compiler-builtins-mem"], cwd=context, env=env, timeout=1800)
        binary = work / "target" / TARGET / "planner/bez-plan"
        info = run(["file", str(binary)], capture_output=True, text=True, timeout=10).stdout.strip()
        if not all(value in info for value in ("ELF 32-bit LSB", "MIPS32 rel2", "/lib/ld-musl-mipsel-sf.so.1")):
            raise RuntimeError("unexpected router artifact architecture or interpreter")
        digest = hashlib.sha256(binary.read_bytes()).hexdigest()
        receipt = {"schema": "bez.router-planner-build.v1", "source_revision": args.revision,
                   "target": TARGET, "rustc": rustc, "compiler": gcc,
                   "binary_sha256": digest, "binary_bytes": binary.stat().st_size,
                   "helper_sha256": staged["files"]["plan-adapter.sh"]["sha256"],
                   "file": info.split(": ", 1)[-1]}
        artifacts = work / "artifacts"
        artifacts.mkdir(exist_ok=True)
        output = artifacts / args.revision
        if output.exists():
            if output.is_symlink() or json.loads((output / "build-receipt.json").read_text()) != receipt:
                raise RuntimeError("existing artifact differs; preserve it and use a new work directory")
            for name, expected in (("bez-plan", digest), ("plan-adapter.sh", receipt["helper_sha256"])):
                if hashlib.sha256((output / name).read_bytes()).hexdigest() != expected:
                    raise RuntimeError("existing artifact was modified")
        else:
            temporary = Path(tempfile.mkdtemp(prefix=".planner-artifact-", dir=artifacts))
            try:
                shutil.copyfile(binary, temporary / "bez-plan")
                (temporary / "bez-plan").chmod(0o755)
                shutil.copyfile(context / "plan-adapter.sh", temporary / "plan-adapter.sh")
                (temporary / "build-receipt.json").write_text(json.dumps(receipt, sort_keys=True, indent=2) + "\n")
                os.rename(temporary, output)
            finally:
                if temporary.exists():
                    shutil.rmtree(temporary)
        print(json.dumps({"built": True, "directory": str(output), **receipt}))


if __name__ == "__main__":
    main()
