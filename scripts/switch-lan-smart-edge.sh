#!/usr/bin/env bash
set -euo pipefail

# Retained only as historical rollback documentation. The former single DNS
# writer bypassed the dual-pool owner and copied transport state into policy.
echo 'This legacy single-resolver switch is retired. Use smart-edge-failover --force primary|backup on the router; use deploy-haos-transparent-smart-edge.sh --apply-policy for policy delivery.' >&2
exit 2
