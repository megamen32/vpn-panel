#!/usr/bin/env bash
# Read-only admission used by every router controller release entry point.
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
router="${1:-root@10.77.0.10}"
revision="${BEZ_PLAN_DEPLOY_REVISION:-$(git -C "$root" rev-parse --verify HEAD^{commit})}"
[[ "$revision" =~ ^[0-9a-f]{40}$ && "$router" =~ ^[A-Za-z0-9_.@:-]+$ ]] || exit 2
helper_sha="$(python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$root/deploy/shared/bez-plan-adapter.sh")"
ssh -o BatchMode=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=5 "$router" sh -s -- "$revision" "$helper_sha" <<'REMOTE'
set -eu
revision=$1 helper_sha=$2
test -x /usr/bin/bez-plan
test -f /usr/lib/vpn-panel/plan-adapter.sh
test ! -L /usr/bin/bez-plan
test ! -L /usr/lib/vpn-panel/plan-adapter.sh
test "$(sha256sum /usr/lib/vpn-panel/plan-adapter.sh | cut -d' ' -f1)" = "$helper_sha"
. /usr/lib/vpn-panel/plan-adapter.sh
BEZ_PLAN_BIN=/usr/bin/bez-plan
bez_plan_sync /usr/lib/vpn-panel/plan-adapter.sh
bez_plan_sync /usr/lib/vpn-panel
metadata=$(/usr/bin/bez-plan engine-version --json)
test "$(printf '%s' "$metadata" | jsonfilter -e '@.schema_version')" = 1
test "$(printf '%s' "$metadata" | jsonfilter -e '@.source_revision')" = "$revision"
for family in regional local_repair dual_edge; do
  printf '%s' "$metadata" | jsonfilter -e '@.families[*]' | grep -Fxq "$family"
done
REMOTE
