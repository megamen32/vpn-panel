#!/usr/bin/env bash
# Public SSH ingress to the HAOS host (10.77.0.12:2228) through the router.
#
#   --dry-run  validate the firewall change on the router (default)
#   --apply   commit the redirects (backup + rollback on error)
#   --status  print the current redirect state
#
# The declared forwards live in deploy/public-ingress/topology.json
# (router.sshIngress); the router-side implementation is
# deploy/router/ssh-ingress.sh.
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
panel_dir="$(cd "$script_dir/.." && pwd)"
router="${SSH_INGRESS_ROUTER:-root@10.77.0.10}"
mode="${1:---dry-run}"
source="$panel_dir/deploy/router/ssh-ingress.sh"

[[ "$mode" == --dry-run || "$mode" == --apply || "$mode" == --status ]] || {
  echo "usage: $0 [--dry-run|--apply|--status]" >&2
  exit 2
}

sh -n "$source"
ssh "$router" "sh -s -- $mode" < "$source"
