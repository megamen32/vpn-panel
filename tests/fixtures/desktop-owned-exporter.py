"""Owned exporter for public-layout provenance tests; never a release controller.

The test repository commits this small implementation as its canonical exporter.
It performs a real pinned Git read and literal transformation. The private test
layout instead uses the actual production exporter; that controller intentionally
does not exist in the public product tree.
"""
import hashlib
import json
from pathlib import Path
import subprocess


def gitleaks_scan(_output, _report):
    raise AssertionError("owned fixture must provide its external scanner")


def prepare(source, output, revision, working_tree):
    source, output = Path(source), Path(output)
    if working_tree or output.resolve().is_relative_to(source.resolve()):
        raise ValueError("owned export requires an exact commit and an external destination")
    def git(*args):
        return subprocess.run(["git", "-C", str(source), *args], check=True,
                              capture_output=True, timeout=5).stdout
    manifest = json.loads(git("show", revision + ":.gitpublic/manifest.json"))
    replacements = json.loads(git("show", revision + ":private/public-replacements.json"))
    output.mkdir()
    hashes = {}
    for name in manifest["files"]:
        text = git("show", revision + ":" + name).decode()
        for rule in replacements:
            text = text.replace(rule["from"], rule["to"])
        raw = text.encode()
        target = output / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(raw)
        mode = git("ls-tree", revision, "--", name).split()[0]
        target.chmod(0o755 if mode == b"100755" else 0o644)
        hashes[name] = hashlib.sha256(raw).hexdigest()
    report = output.parent / (output.name + "-verification")
    report.mkdir()
    gitleaks_scan(output, report)
    result = {"source_revision": revision, "verified": True,
              "private_value_findings": [], "public_files": len(hashes), "hashes": hashes,
              "tree_sha256": hashlib.sha256(json.dumps(hashes, sort_keys=True).encode()).hexdigest()}
    (report / "export.json").write_text(json.dumps(result))
    return result
