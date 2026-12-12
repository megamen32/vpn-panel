#!/usr/bin/env bash
# Validate or gracefully update the existing server-100 SNI router.
# Nginx owns public :443; HAProxy owns the retained PROXY :14445 lane.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
TOPOLOGY_SOURCE="$REPO_DIR/deploy/public-ingress/topology.json"
ACTION="${1:---dry-run}"
shift "$(( $# > 0 ? 1 : 0 ))"

case "$ACTION" in
  --stage) [[ "$#" == 1 ]]; mode=stage ;;
  --dry-run) [[ "$#" == 3 ]] || { echo "Usage: $0 --dry-run CANDIDATE LIVE_SHA CANDIDATE_SHA" >&2; exit 2; }; mode=check ;;
  --apply) [[ "$#" == 3 ]]; mode=apply ;;
  --rollback) [[ "$#" == 3 ]]; mode=rollback ;;
  *) echo "Usage: $0 --stage NEW_FILE | --dry-run/--apply/--rollback CANDIDATE LIVE_SHA CANDIDATE_SHA" >&2; exit 2 ;;
esac

command -v jq >/dev/null
[[ "$(jq -er '.policy.primary' "$TOPOLOGY_SOURCE")" =~ ^(server-100|haos)$ ]]
[[ "$(jq -er '.server100.defaultBackend' "$TOPOLOGY_SOURCE")" == "127.0.0.1:8444" ]]
node "$SCRIPT_DIR/render-public-ingress.mjs" --check

# Never restart, stop or enable HAProxy, replace its complete live config from
# a stale repository snapshot, or take ownership of the Nginx public socket.
exec sudo -n python3 "$SCRIPT_DIR/reload-server100-public-ingress.py" "$mode" "$@"
