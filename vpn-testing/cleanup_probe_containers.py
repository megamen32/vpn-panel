#!/usr/bin/env python3
"""Reconcile only sidecars labelled with one finished remote runner root."""
from __future__ import annotations

import argparse
import re
from pathlib import Path

from unified_runner import _docker_command, _run


def cleanup(work_root: Path) -> None:
    root = work_root.resolve()
    if not root.name.startswith("vpn-unified-"):
        raise ValueError("Refusing an unrelated work root")
    docker = _docker_command()
    selector = f"label=io.bezrabotnyi.vpn-panel.work-root={root}"
    listed = _run([*docker, "ps", "-aq", "--filter", selector], timeout=10, check=True)
    identities = listed.stdout.split()
    if any(not re.fullmatch(r"[0-9a-f]{12,64}", identity) for identity in identities):
        raise RuntimeError("Invalid container receipt")
    if not identities:
        return
    removed = _run([*docker, "rm", "-f", "-v", *identities], timeout=15)
    remaining = _run([*docker, "ps", "-aq", "--filter", selector], timeout=5, check=True)
    if remaining.stdout.strip():
        raise RuntimeError("Owned sidecar cleanup remains incomplete")
    # A concurrently expired --rm sidecar can make rm return nonzero while
    # the reconciliation confirms that this exact run owns nothing anymore.


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--work-root", type=Path, required=True)
    cleanup(parser.parse_args().work_root)
