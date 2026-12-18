#!/usr/bin/env python3
"""Stage the shared Rust source from one Git commit for an isolated image build."""

import argparse
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import subprocess
import tarfile
import tempfile

PREFIX = "rust/bez-autoheal/"
ADAPTER = "deploy/shared/bez-plan-adapter.sh"
MARKER = ".bez-build-context.json"


def archive_files(source, revision):
    if not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise ValueError("An exact source commit is required")
    try:
        result = subprocess.run(["git", "-C", str(source), "archive", "--format=tar", revision,
                                 "--", PREFIX.rstrip("/"), ADAPTER], check=True, capture_output=True,
                                timeout=30)
    except subprocess.CalledProcessError as error:
        raise ValueError("Source revision lacks the required shared planner context") from error
    if len(result.stdout) > 32 * 1024 * 1024:
        raise ValueError("Unexpected shared-core source size")
    files = {}
    with tarfile.open(fileobj=io.BytesIO(result.stdout), mode="r:") as archive:
        for item in archive.getmembers():
            if item.isdir():
                continue
            if not item.isfile() or not (item.name.startswith(PREFIX) or item.name == ADAPTER):
                raise ValueError("Shared-core source must contain only regular files")
            name = "plan-adapter.sh" if item.name == ADAPTER else item.name[len(PREFIX):]
            path = PurePosixPath(name)
            if (not name or path.is_absolute() or ".." in path.parts
                    or any(part in (".git", "target") for part in path.parts)):
                raise ValueError("Invalid shared-core source path")
            files[name] = (archive.extractfile(item).read(), 0o755 if item.mode & 0o111 else 0o644)
    for required in ("Cargo.toml", "Cargo.lock", "crates/bez-domain/Cargo.toml",
                     "crates/bez-plan/Cargo.toml", "crates/bez-plan/src/main.rs", "plan-adapter.sh"):
        if required not in files:
            raise ValueError("Source commit lacks the shared planner: " + required)
    files[".source-revision"] = ((revision + "\n").encode(), 0o644)
    return files


def verify_owned_context(path):
    if path.is_symlink() or not path.is_dir() or path.stat().st_uid != os.getuid():
        raise ValueError("Existing build context is not an owned directory")
    marker = path / MARKER
    if marker.is_symlink() or not marker.is_file():
        raise ValueError("Existing directory is not a generated Bez build context")
    receipt = json.loads(marker.read_text())
    if receipt.get("schema") != "bez.build-context.v1" or not isinstance(receipt.get("files"), dict):
        raise ValueError("Unrecognized build-context receipt")
    found = {}
    for item in path.rglob("*"):
        if item.is_symlink():
            raise ValueError("Generated build context contains a symlink")
        if not item.is_file() and not item.is_dir():
            raise ValueError("Generated build context contains a special file")
        if item.is_file() and item != marker:
            found[item.relative_to(path).as_posix()] = {
                "sha256": hashlib.sha256(item.read_bytes()).hexdigest(),
                "executable": bool(item.stat().st_mode & 0o111),
            }
    if found != receipt["files"]:
        raise ValueError("Generated build context has modified or additional files")
    return receipt


def stage(source, revision, output):
    source, output = source.resolve(), output.absolute()
    if output == source or output in source.parents:
        raise ValueError("Build context cannot replace its source")
    files = archive_files(source, revision)
    receipt = {"schema": "bez.build-context.v1", "source_revision": revision,
               "files": {name: {"sha256": hashlib.sha256(data).hexdigest(),
                                 "executable": bool(mode & 0o111)}
                         for name, (data, mode) in sorted(files.items())}}
    if output.exists() or output.is_symlink():
        if verify_owned_context(output) == receipt:
            return receipt
    output.parent.mkdir(parents=True, exist_ok=True)
    temporary = Path(tempfile.mkdtemp(prefix=".bez-context-", dir=output.parent))
    backup = None
    try:
        for name, (data, mode) in files.items():
            target = temporary / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
            target.chmod(mode)
        (temporary / MARKER).write_text(json.dumps(receipt, sort_keys=True, indent=2) + "\n")
        if output.exists():
            # Only a verified, reproducible context can be replaced. Preserve any
            # user modification instead of deleting it during another build.
            verify_owned_context(output)
            backup = temporary.with_name(temporary.name + "-previous")
            os.rename(output, backup)
        try:
            os.rename(temporary, output)
        except BaseException:
            if backup is not None:
                os.rename(backup, output)
                backup = None
            raise
        if backup is not None:
            shutil.rmtree(backup)
        return receipt
    finally:
        if temporary.exists():
            shutil.rmtree(temporary)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--revision", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    receipt = stage(args.source, args.revision, args.output)
    print(json.dumps({"staged": True, "source_revision": receipt["source_revision"],
                      "files": len(receipt["files"]), "output": str(args.output)}))


if __name__ == "__main__":
    main()
