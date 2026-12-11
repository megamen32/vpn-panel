#!/usr/bin/env bash
# Strict test2git pre-push hook; pass Git's outgoing-ref records unchanged.
set -euo pipefail
REPO_ROOT="$(git rev-parse --show-toplevel)"
exec "$REPO_ROOT/scripts/test2git-vpn-panel.sh" --pre-push
