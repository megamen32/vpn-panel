#!/usr/bin/env bash
# Policy access to every ready copy of the standby Smart Edge in k3s.
# --status prints one appliedPolicyRevision only when all copies agree.
# --apply REVISION reads the policy payload from stdin and applies it to each.
# --proxy-users prints the protected proxy users of one copy; never log it.
set -euo pipefail
kubectl_bin="${KUBECTL_BIN:-kubectl}"
kubeconfig="${SMART_EDGE_STANDBY_KUBECONFIG:-/etc/vpn-panel/smart-edge-standby.kubeconfig}"
# kubectl on the panel host is k3s; keep it away from the root-only k3s config.
export K3S_CONFIG_FILE=/dev/null
helper=/usr/bin/apply-smartdns-policy.py
kube() { "$kubectl_bin" --kubeconfig "$kubeconfig" --request-timeout=30s -n vpn "$@"; }
die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

ready_pods() {
    kube get pods -l app=smart-edge-standby -o json | jq -r '
        .items[] | select(.metadata.deletionTimestamp == null)
        | select(any(.status.conditions[]?; .type == "Ready" and .status == "True"))
        | .metadata.name'
}
pod_status() { kube exec "$1" -c smart-edge -- python3 "$helper" --status; }
print_status() {
    local pod
    for pod in "${pods[@]}"; do
        pod_status "$pod" | jq -c --arg pod "$pod" '{pod: $pod, revision: (.appliedPolicyRevision // "")}'
    done | jq -cs '{appliedPolicyRevision: ((map(.revision) | unique) as $r | if ($r | length) == 1 then $r[0] else "" end), copies: .}'
}

mapfile -t pods < <(ready_pods)
((${#pods[@]} > 0)) || die 'no ready standby Smart Edge copy in namespace vpn'
case "${1:-}" in
    --status) print_status ;;
    --apply)
        revision="${2:-}"
        [[ "$revision" =~ ^[0-9a-f]{64}$ ]] || die 'invalid policy revision'
        payload="$(cat)"
        for pod in "${pods[@]}"; do
            previous="$(pod_status "$pod" | jq -r '.appliedPolicyRevision // ""')"
            printf '%s' "$payload" | kube exec -i "$pod" -c smart-edge -- python3 "$helper" \
                --expected-revision "$revision" --previous-revision "$previous" >/dev/null
        done
        print_status ;;
    --proxy-users) kube exec "${pods[0]}" -c smart-edge -- cat /data/proxy-users.json ;;
    *) echo "Usage: $0 --status | --apply REVISION | --proxy-users" >&2; exit 2 ;;
esac
