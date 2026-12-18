#!/usr/bin/env python3
"""Admit an audited public build without changing its actual source identity.

This is a read-only Git/receipt verifier. It reproduces the pinned exporter in
owned temporary space, including its normal secret scan; it never publishes.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import tempfile

SCHEMA = "bez.desktop.source-provenance.v1"
CANONICAL = "megamen32/vpn-panel"
PUBLIC = "megamen32/vpn-panel"
CHECKS = {"node-install", "node-test", "node-build", "rust-format", "rust-check", "rust-clippy", "rust-test"}


def fail(message):
    raise ValueError(message)


def sha(value):
    return hashlib.sha256(value).hexdigest()


def exact_hash(value, length):
    return isinstance(value, str) and re.fullmatch("[0-9a-f]{" + str(length) + "}", value) is not None


def regular(path, limit=4 * 1024 * 1024):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            fail("provenance input is not a bounded regular file")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            value = stream.read(limit + 1)
        if len(value) > limit:
            fail("provenance input exceeds its bound")
        return value, info
    finally:
        os.close(fd)


def ordinary_directory(path):
    if not stat.S_ISDIR(path.lstat().st_mode):
        fail("provenance directory is not ordinary")


def safe_name(name):
    if (not isinstance(name, str) or not name or "\0" in name or "\\" in name
            or name.startswith("/") or any(p in ("", ".", "..", ".git") for p in name.split("/"))):
        fail("unsafe audited path")
    return name


def git(repo, *args, limit=128 * 1024 * 1024, data=None):
    result = subprocess.run(["git", "--no-optional-locks", "-C", str(repo), *args], input=data,
                            capture_output=True, timeout=30)
    if result.returncode or len(result.stdout) > limit:
        fail("exact Git provenance lookup failed")
    return result.stdout


def public_objects(repo, commit):
    rows = git(repo, "ls-tree", "-r", "-l", "-z", "--full-tree", commit, limit=8 * 1024 * 1024)
    entries, total = {}, 0
    for row in rows.split(b"\0"):
        if not row:
            continue
        metadata, raw_name = row.split(b"\t", 1)
        mode, kind, object_id, raw_size = metadata.decode().split()
        name = safe_name(raw_name.decode("utf-8"))
        if mode not in ("100644", "100755") or kind != "blob" or name in entries:
            fail("public Git tree contains an unsupported file type")
        size = int(raw_size)
        total += size
        if size < 0 or total > 128 * 1024 * 1024 or len(entries) >= 20000:
            fail("public Git source exceeds its bound")
        entries[name] = (object_id, mode, size)
    if not entries:
        fail("public Git tree is empty")
    payload = ("\n".join(v[0] for v in entries.values()) + "\n").encode()
    blobs = git(repo, "cat-file", "--batch", data=payload, limit=total + len(entries) * 128)
    offset, hashes = 0, {}
    for name, (object_id, _mode, size) in entries.items():
        end = blobs.find(b"\n", offset)
        if end < 0 or blobs[offset:end].decode() != f"{object_id} blob {size}":
            fail("public Git blob framing differs")
        start, stop = end + 1, end + 1 + size
        if blobs[stop:stop + 1] != b"\n":
            fail("public Git blob is incomplete")
        hashes[name] = sha(blobs[start:stop])
        offset = stop + 1
    if offset != len(blobs):
        fail("unexpected public Git blob output")
    return hashes, {name: mode for name, (_, mode, _) in entries.items()}


def verify_candidate(candidate, hashes, modes):
    ordinary_directory(candidate)
    for name, expected in hashes.items():
        path = candidate
        parts = PurePosixPath(safe_name(name)).parts
        for part in parts[:-1]:
            path = path / part
            ordinary_directory(path)
        raw, info = regular(path / parts[-1], 128 * 1024 * 1024)
        mode = "100755" if info.st_mode & 0o111 else "100644"
        if sha(raw) != expected or mode != modes[name]:
            fail("audited public candidate changed after publication")


def reproduce(source, commit, output, *, scanner=None):
    # Read the exporter from this exact private commit, never a dirty checkout.
    code = git(source, "show", commit + ":scripts/export-public.py", limit=1024 * 1024)
    namespace = {"__name__": "desktop_provenance_export", "__file__": str(source / "scripts/export-public.py")}
    exec(compile(code, namespace["__file__"], "exec"), namespace)
    if scanner is not None:  # Owned unit fixtures replace only the external scanner.
        namespace["gitleaks_scan"] = scanner
    result = namespace["prepare"](source, output, commit, False)
    modes = {name: "100755" if (output / name).stat().st_mode & 0o111 else "100644" for name in result["hashes"]}
    return result, modes


def verify(source, commit, candidate, scratch, *, scanner=None):
    if not exact_hash(commit, 40):
        fail("canonical provenance requires an exact commit")
    source, candidate, scratch = Path(source), Path(candidate), Path(scratch)
    ordinary_directory(candidate)
    ordinary_directory(scratch)
    source, candidate, scratch = source.resolve(), candidate.resolve(), scratch.resolve()
    origin = git(source, "config", "--get", "remote.origin.url").decode().strip()
    if origin not in {"https://github.com/" + CANONICAL + ".git", "git@github.com:" + CANONICAL + ".git",
                      "ssh://git@github.com/" + CANONICAL + ".git"}:
        fail("canonical Git repository binding differs")
    if git(source, "rev-parse", "--verify", commit + "^{commit}").decode().strip() != commit:
        fail("canonical source commit differs")
    policy = json.loads(git(source, "show", commit + ":.gitpublic/manifest.json", limit=1024 * 1024))
    if policy.get("version") != 1 or policy.get("target") != PUBLIC:
        fail("canonical public export target differs")
    evidence = candidate.parent / (candidate.name + "-verification")
    ordinary_directory(evidence)
    raw = {name: regular(evidence / name)[0] for name in ("export.json", "validation.json", "publication-state.json")}
    audit, validation, publication = (json.loads(raw[name]) for name in ("export.json", "validation.json", "publication-state.json"))
    hashes = audit.get("hashes")
    if (audit.get("verified") is not True or audit.get("source_revision") != commit
            or audit.get("private_value_findings") != [] or not isinstance(hashes, dict) or not 1 <= len(hashes) <= 20000
            or type(audit.get("public_files")) is not int or audit["public_files"] != len(hashes)):
        fail("a matching audited immutable export receipt is required")
    for name, value in hashes.items():
        safe_name(name)
        if not exact_hash(value, 64):
            fail("invalid audited file digest")
    tree_hash = sha(json.dumps(hashes, sort_keys=True).encode())
    if audit.get("tree_sha256") != tree_hash:
        fail("audited tree digest differs from its file inventory")
    checks = validation.get("checks")
    if (validation.get("passed") is not True or validation.get("tree_sha256") != tree_hash
            or not isinstance(checks, list) or set(checks) != CHECKS or len(checks) != len(CHECKS)):
        fail("complete matching public validation receipt is required")
    public_commit, public_tree = publication.get("public_commit"), publication.get("public_tree")
    if (publication.get("published") is not True or publication.get("source_revision") != commit
            or publication.get("tree_sha256") != tree_hash or publication.get("public_repository") != PUBLIC
            or not exact_hash(public_commit, 40) or not exact_hash(public_tree, 40)):
        fail("matching public publication receipt is required")
    if git(candidate, "config", "--get", "remote.public.url").decode().strip() != "https://github.com/" + PUBLIC + ".git":
        fail("public Git repository binding differs")
    if (git(candidate, "rev-parse", "--verify", public_commit + "^{commit}").decode().strip() != public_commit
            or git(candidate, "rev-parse", public_commit + "^{tree}").decode().strip() != public_tree):
        fail("public commit or tree differs from publication receipt")
    public_hashes, public_modes = public_objects(candidate, public_commit)
    if public_hashes != hashes:
        fail("public Git tree differs from the complete audited inventory")
    verify_candidate(candidate, hashes, public_modes)
    with tempfile.TemporaryDirectory(prefix="desktop-source-proof-", dir=scratch) as temporary:
        regenerated, modes = reproduce(source, commit, Path(temporary) / "export", scanner=scanner)
        if (regenerated.get("verified") is not True or regenerated.get("source_revision") != commit
                or regenerated.get("tree_sha256") != tree_hash or regenerated.get("hashes") != hashes or modes != public_modes):
            fail("public source does not reproduce from the exact canonical exporter")
    verify_candidate(candidate, hashes, public_modes)
    if any(regular(evidence / name)[0] != body for name, body in raw.items()):
        fail("publication evidence changed during source admission")
    return {"schema": SCHEMA, "canonicalRepository": CANONICAL, "canonicalCommit": commit,
            "publicRepository": PUBLIC, "publicCommit": public_commit, "publicTree": public_tree,
            "exportTreeSha256": tree_hash, "exportReceiptSha256": sha(raw["export.json"]),
            "validationReceiptSha256": sha(raw["validation.json"]),
            "publicationReceiptSha256": sha(raw["publication-state.json"])}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--public-export", type=Path, required=True)
    parser.add_argument("--scratch", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(verify(args.source, args.commit, args.public_export, args.scratch), sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        raise SystemExit("Desktop source provenance rejected: " + str(error))
