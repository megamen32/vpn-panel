#!/usr/bin/env python3
# REMOVE_AFTER(2027-03-30): a one-time move of the policy file, done. Nothing replaces it.
"""Move the canonical policy into its narrowly writable directory.

Run --check first. Apply once with the panel writer stopped during the path
switch; repeat runs are idempotent. No policy contents are printed.
"""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import pwd
import stat
import tempfile
import time


def plan(base):
    legacy = base / "smart-dns-policy.json"
    directory = base / "smart-dns"
    target = directory / "policy.json"
    if directory.is_symlink() or (directory.exists() and not directory.is_dir()):
        raise ValueError("policy directory must be a real directory")
    if target.is_symlink() or (target.exists() and not target.is_file()):
        raise ValueError("policy target must be a regular file")
    if legacy.is_symlink():
        if legacy.resolve(strict=True) != target:
            raise ValueError("legacy policy symlink points outside the canonical store")
        data = target.read_bytes()
        migrated = True
    elif legacy.is_file():
        data = legacy.read_bytes()
        migrated = False
        if target.exists() and target.read_bytes() != data:
            raise ValueError("existing canonical target differs; automatic migration refused")
    else:
        raise ValueError("legacy canonical policy is missing or not a regular file")
    document = json.loads(data)
    if not isinstance(document, dict) or not isinstance(document.get("rules"), list):
        raise ValueError("canonical policy must be an object containing rules")
    return legacy, directory, target, data, migrated


def migrate(base, uid, gid, apply=False):
    base = Path(base).resolve(strict=True)
    legacy, directory, target, data, migrated = plan(base)
    result = {"canonicalPath": str(target), "legacyPath": str(legacy),
              "alreadyMigrated": migrated, "sha256": hashlib.sha256(data).hexdigest(),
              "applied": False}
    if not apply:
        return result
    lock_path = base / ".smart-dns-policy-migration.lock"
    with lock_path.open("a+b") as lock:
        os.chmod(lock_path, 0o600)
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        legacy, directory, target, locked_data, migrated = plan(base)
        if locked_data != data:
            raise RuntimeError("policy changed while migration was prepared")
        directory.mkdir(mode=0o750, exist_ok=True)
        os.chown(directory, uid, gid)
        os.chmod(directory, 0o750)
        if not migrated:
            # Copy, validate and fsync the new store before the old path changes.
            fd, candidate = tempfile.mkstemp(prefix=".policy.candidate.", dir=directory)
            try:
                with os.fdopen(fd, "wb") as stream:
                    os.fchmod(stream.fileno(), 0o600)
                    os.fchown(stream.fileno(), uid, gid)
                    stream.write(data)
                    stream.flush()
                    os.fsync(stream.fileno())
                if legacy.read_bytes() != data:
                    raise RuntimeError("policy writer is still active; stop it and retry")
                os.replace(candidate, target)
            finally:
                if os.path.exists(candidate):
                    os.unlink(candidate)
            backup = base / f"smart-dns-policy.json.before-directory-{time.time_ns()}-{os.getpid()}"
            with backup.open("xb") as stream:
                os.fchmod(stream.fileno(), 0o600)
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            link = base / f".smart-dns-policy.link-{time.time_ns()}-{os.getpid()}"
            try:
                link.symlink_to("smart-dns/policy.json")
                if legacy.read_bytes() != data:
                    raise RuntimeError("policy writer changed before the path switch")
                os.replace(link, legacy)
            finally:
                if link.is_symlink():
                    link.unlink()
            result["backupPath"] = str(backup)
        os.chown(target, uid, gid)
        os.chmod(target, 0o600)
        for path in (directory, base):
            fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        if not stat.S_ISREG(target.stat().st_mode) or legacy.resolve() != target:
            raise RuntimeError("policy store readback failed")
        result["applied"] = True
        return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", type=Path, default=Path("/etc/vpn-panel"))
    parser.add_argument("--owner", default="vpnuser")
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--check", action="store_true")
    modes.add_argument("--apply", action="store_true")
    args = parser.parse_args()
    account = pwd.getpwnam(args.owner)
    if args.apply and os.geteuid() != 0:
        parser.error("--apply requires root for the narrow directory ownership change")
    try:
        print(json.dumps(migrate(args.directory, account.pw_uid, account.pw_gid, args.apply)))
    except (OSError, ValueError, RuntimeError) as error:
        parser.exit(1, f"policy store migration failed: {error}\n")


if __name__ == "__main__":
    main()
