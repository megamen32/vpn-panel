#!/usr/bin/env python3
"""Build the deployment tree of one installation from this checkout.

The repository carries documentation addresses and names only. A private values
file says what each of them is in a real installation; deployment files (see
RENDERED) get the real values, everything else is copied as is. The Rust
and Go programs are not rendered: they read their settings from VPN_PANEL_INFRA_CONFIG.

    render-operator.py --values /etc/vpn-panel/operator-values.json --output DIR
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys

RENDERED = ("deploy/", "infra/", "scripts/", "src/")
# The public HAOS image reads target topology from Supervisor options.
PUBLIC_ADDON = "deploy/haos/transparent-smart-edge-addon/"
# Product code and tests inside those folders keep their neutral values.
VERBATIM = re.compile(r"\.(go|rs|md)$|(^|/)tests?/|\.test\.")
NUMERIC = re.compile(r"\d{1,3}(?:\.\d{1,3}){3}|\d{1,3}(?:-\d{1,3}){3}")
WORD = re.compile(r"[A-Za-z0-9.-]+")
DOT = r"(?:\\{0,2}\.|\[\.\])"


def spellings(public, real):
    """The value itself, its forms inside regular expressions, and its slug."""
    yield public, real
    if "." not in public:
        return
    yield re.escape(public), re.escape(real)
    yield re.escape(public).replace("\\", "\\\\"), re.escape(real).replace("\\", "\\\\")
    yield public.replace(".", "[.]"), real.replace(".", "[.]")
    if WORD.fullmatch(public) and WORD.fullmatch(real):
        yield public.replace(".", "-"), real.replace(".", "-")


def read_values(document):
    if not isinstance(document, dict) or document.get("version") != 1 or not isinstance(document.get("values"), dict):
        raise ValueError("operator values must be {version: 1, values: {public: real}}")
    table = {}
    for public, real in document["values"].items():
        if len(public) < 4 or not isinstance(real, str) or not real:
            raise ValueError("invalid operator value for " + json.dumps(public))
        for left, right in spellings(public, real):
            if table.setdefault(left, right) != right:
                raise ValueError("conflicting operator values for " + json.dumps(left))
    return table


def compile_renderer(table):
    """One pass, longest first: a real value never becomes input to another rule."""
    if not table:
        return lambda text: text

    def guarded(key):
        plain = key.replace("\\", "").replace("[.]", ".")
        body = re.escape(key)
        # 10.0.0.1 must not match inside 10.0.0.12 or 110.0.0.1.
        return rf"(?<!\d){body}(?!\d)(?!{DOT}\d)" if NUMERIC.fullmatch(plain) else body

    pattern = re.compile("|".join(guarded(key) for key in sorted(table, key=len, reverse=True)))
    preceded = re.compile(rf"\d{DOT}$")

    def replace(match):
        key, start = match.group(0), match.start()
        plain = key.replace("\\", "").replace("[.]", ".")
        if NUMERIC.fullmatch(plain) and preceded.search(match.string[max(0, start - 5):start]):
            return key
        return table[key]

    return lambda text: pattern.sub(replace, text)


def is_rendered(name):
    return name.startswith(RENDERED) and not name.startswith(PUBLIC_ADDON) and not VERBATIM.search(name)


def tracked_files(source):
    out = subprocess.run(["git", "ls-files", "-z"], cwd=source, check=True, capture_output=True).stdout
    return [name for name in out.decode().split("\0") if name]


def copy_file(source, target, render):
    target.parent.mkdir(parents=True, exist_ok=True)
    raw = source.read_bytes()
    try:
        raw = render(raw.decode("utf-8")).encode("utf-8")
    except UnicodeDecodeError:
        pass  # binary files carry no values
    target.write_bytes(raw)
    target.chmod(source.stat().st_mode & 0o777)


def build(source, output, values, overlay=None):
    """Write the tree. Names are rendered as well as contents."""
    render = compile_renderer(values)
    same = lambda text: text
    if output.exists():
        raise ValueError("output already exists: " + str(output))
    output.mkdir(mode=0o700, parents=True)
    # Private files come with the overlay, which keeps their permissions.
    names = [name for name in tracked_files(source) if not name.startswith("private/")]
    for name in names:
        path = source / name
        rendered = is_rendered(name)
        target = output / (render(name) if rendered else name)
        if path.is_symlink():
            target.parent.mkdir(parents=True, exist_ok=True)
            target.symlink_to(path.readlink())
        elif path.is_file():
            copy_file(path, target, render if rendered else same)
    # Files that exist only in the installation, such as its list of servers.
    if overlay:
        shutil.copytree(overlay, output, dirs_exist_ok=True)
    return len(names)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--source", type=Path, default=Path(__file__).resolve().parent.parent)
    parser.add_argument("--values", type=Path, required=True)
    parser.add_argument("--overlay", type=Path, help="private files to lay over the tree")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        values = read_values(json.loads(args.values.read_text(encoding="utf-8")))
        count = build(args.source.resolve(), args.output.resolve(), values, args.overlay)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        print("ERROR: " + str(error), file=sys.stderr)
        return 1
    print(f"{count} files written to {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
