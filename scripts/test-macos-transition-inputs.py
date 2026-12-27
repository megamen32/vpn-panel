#!/usr/bin/env python3
"""Non-installing input admission for a real Mac ARM64 1.4.4 -> 1.4.5 -> 1.4.90 test.

The baseline size/hash comes from the published v1.4.4 release asset metadata:
https://github.com/megamen32/vpn-panel/releases/tag/v1.4.4
For the other two versions, supply genuine package receipts and trusted expected
size/hash/source commit obtained independently from the release owner. This gate
only compares metadata and bytes; it does not prove signing, publisher provenance,
installation, update behavior, or successful connectivity. It never downloads or
executes packages. Do not manufacture receipts or substitute test-build artifacts.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat

PLATFORM = "macos-arm64"
VERSIONS = ("1.4.4", "1.4.5", "1.4.90")
BASE_SIZE = 64137955
BASE_SHA256 = "fb51bf42c65d988c87ebaa0a3274c708a6669bbe7ac351000473aa187da0bbae"
MAX_PACKAGE = 256 * 1024 * 1024
MAX_RECEIPT = 8192


def expected_name(version):
    if version not in VERSIONS:
        raise ValueError("unexpected transition version")
    return f"Bez-{version}-{PLATFORM}.pkg"


def validate_expected(version, size, digest, commit):
    expected_name(version)
    if type(size) is not int or not 0 < size <= MAX_PACKAGE:
        raise ValueError("invalid independently supplied package size")
    if not isinstance(digest, str) or not re.fullmatch("[0-9a-f]{64}", digest):
        raise ValueError("invalid independently supplied package hash")
    if version != "1.4.4" and (
        not isinstance(commit, str) or not re.fullmatch("[0-9a-f]{40}", commit)
    ):
        raise ValueError("invalid independently supplied source commit")


def validate_receipt(version, receipt, size, digest, commit):
    validate_expected(version, size, digest, commit)
    expected = {
        "schema": "bez.desktop.installer.v1",
        "platform": PLATFORM,
        "version": version,
        "file": expected_name(version),
        "size": size,
        "sha256": digest,
        "sourceCommit": commit,
    }
    if not isinstance(receipt, dict) or "testBuild" in receipt:
        raise ValueError("missing or test-build installer receipt")
    if type(receipt.get("size")) is not int or any(
        receipt.get(k) != v for k, v in expected.items()
    ):
        raise ValueError("installer receipt differs from independent release metadata")


def validate_observation(version, observed_name, size, digest, expected_size, expected_digest):
    if (
        observed_name != expected_name(version)
        or size != expected_size
        or digest != expected_digest
    ):
        raise ValueError("installer bytes or name differ from independent release metadata")


def open_regular(path, limit):
    # Only explicit local files; no implicit directories or package execution.
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= limit:
            raise ValueError("input must be a bounded regular file")
        return os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise


def read_receipt(path, version):
    if path.name != expected_name(version) + ".json":
        raise ValueError("unexpected installer receipt filename")
    with open_regular(path, MAX_RECEIPT) as stream:
        data = stream.read(MAX_RECEIPT + 1)
    if len(data) > MAX_RECEIPT:
        raise ValueError("oversized installer receipt")
    return json.loads(data.decode("utf-8"))


def observe_package(path, version, expected_size, expected_digest):
    if path.name != expected_name(version):
        raise ValueError("unexpected installer filename")
    with open_regular(path, MAX_PACKAGE) as stream:
        before = os.fstat(stream.fileno())
        if before.st_size != expected_size:
            raise ValueError("installer size differs from independent release metadata")
        h = hashlib.sha256()
        count = 0
        while chunk := stream.read(1024 * 1024):
            count += len(chunk)
            if count > expected_size:
                raise ValueError("installer grew during read")
            h.update(chunk)
        after = os.fstat(stream.fileno())
        if (before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (
            after.st_size, after.st_mtime_ns, after.st_ctime_ns
        ):
            raise ValueError("installer changed during read")
    validate_observation(version, path.name, count, h.hexdigest(), expected_size, expected_digest)


def arguments(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--baseline", type=Path, required=True)
    for name in ("bridge", "candidate"):
        p.add_argument(f"--{name}", type=Path, required=True)
        p.add_argument(f"--{name}-receipt", type=Path, required=True)
        p.add_argument(f"--{name}-expected-size", type=int, required=True)
        p.add_argument(f"--{name}-expected-sha256", required=True)
        p.add_argument(f"--{name}-expected-source-commit", required=True)
    return p.parse_args(argv)


def main(argv=None):
    a = arguments(argv)
    try:
        # Verify both later metadata records first, before reading package bytes.
        for label, version in (("bridge", "1.4.5"), ("candidate", "1.4.90")):
            receipt = read_receipt(getattr(a, f"{label}_receipt"), version)
            size = getattr(a, f"{label}_expected_size")
            digest = getattr(a, f"{label}_expected_sha256")
            commit = getattr(a, f"{label}_expected_source_commit")
            validate_receipt(version, receipt, size, digest, commit)
        validate_expected("1.4.4", BASE_SIZE, BASE_SHA256, None)
        observe_package(a.baseline, "1.4.4", BASE_SIZE, BASE_SHA256)
        for label, version in (("bridge", "1.4.5"), ("candidate", "1.4.90")):
            observe_package(
                getattr(a, label), version, getattr(a, f"{label}_expected_size"),
                getattr(a, f"{label}_expected_sha256"),
            )
    except (OSError, ValueError):
        raise SystemExit("input rejected: missing, changed, invalid or mismatched release input")
    print("Input bytes and expected metadata match; installation/update/signature/provenance NOT tested.")


if __name__ == "__main__":
    main()
