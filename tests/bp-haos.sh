#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
entry=scripts/deploy-haos-transparent-smart-edge.sh
! grep -Eq 'tsx|render-haos-finland-transport.ts' "$entry" || exit 1
export HAOS_SMART_EDGE_TRANSPORT_RENDERER=${1:?path to bp-haos} SSH_BIN=/bin/true
export LAN_SMART_DNS_PUBLIC_EDGE_IP=203.0.113.2 DATABASE_URL='' VPN_PANEL_ENV_PATH=/dev/null
node() { exit 99; }
export -f node
bash "$entry" --check
source <(sed '/^case /,$d' "$entry")
(
    transport_renderer=/missing
    standby_policy=fixture_status
    remote_container() { echo fixture; }
    panel_edge_auth_token() { echo fixture; }
    policy_ssh() { if [[ $1 == *--revision ]]; then printf '%064d' 1; else echo '{}'; fi; }
    fixture_status() {
        if [[ $1 != *--status* ]]; then jq -e '.edgeAuth.token == "fixture"' >/dev/null; fi
        printf '{"appliedPolicyRevision":"%064d"}' 1
    }
    haos_ssh() { fixture_status "$@"; }
    run_policy_apply
)
export VPN_PANEL_SECURE_CONFIG=tests/bp-haos/secure.json VPN_PANEL_INFRA_CONFIG=config/infrastructure.example.json
chmod 600 "$VPN_PANEL_SECURE_CONFIG"
render_transport < tests/bp-haos/input.json | jq -e --slurpfile expected tests/bp-haos/output.json '. == $expected[0]' >/dev/null
if echo '{"outbounds":[]}' | render_transport; then exit 1; fi
