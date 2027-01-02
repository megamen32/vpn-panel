#!/usr/bin/env bash

set -Eeuo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
panel_dir="$(cd "$script_dir/.." && pwd)"

addon_source="${HAOS_SMART_EDGE_ADDON_SOURCE:-$panel_dir/deploy/haos/transparent-smart-edge-addon}"
haos_target="${HAOS_SMART_EDGE_HOST:-root@10.77.0.12}"
haos_port="${HAOS_SMART_EDGE_PORT:-2228}"
haos_apps_root="${HAOS_SUPERVISOR_APPS_ROOT:-/mnt/data/supervisor/addons/local}"
haos_data_root="${HAOS_SUPERVISOR_DATA_ROOT:-/mnt/data/supervisor/apps/data}"
haos_helper_image="${HAOS_HELPER_IMAGE:-alpine:3.22}"
remote_source_name=transparent_smart_edge
addon_slug=00000000_bezrabotnyi_transparent_smart_edge
container_name=app_00000000_bezrabotnyi_transparent_smart_edge

policy_target="${HAOS_SMART_EDGE_POLICY_HOST:-vpnuser@10.77.0.11}"
policy_port="${HAOS_SMART_EDGE_POLICY_PORT:-22}"
policy_path="${HAOS_SMART_EDGE_POLICY_PATH:-/opt/smart-dns/config.json}"
panel_policy_path="${VPN_PANEL_SMART_DNS_POLICY:-/etc/vpn-panel/smart-dns-policy.json}"
server44_target="${HAOS_SMART_EDGE_SERVER44_HOST:-vpnuser@10.77.0.40}"
server44_port="${HAOS_SMART_EDGE_SERVER44_PORT:-22}"
server44_config="${HAOS_SMART_EDGE_SERVER44_CONFIG:-/etc/sing-box/config.json}"
smart_dns_public_edge_ip="${LAN_SMART_DNS_PUBLIC_EDGE_IP:-$(python3 "$script_dir/lan-dns-policy.py" --edge-ip)}"
# --- public DNS on the edge -------------------------------------------------
# The public DoH, DoT and plain DNS live on the edge. The certificate is
# issued on the panel host (Let's Encrypt DNS-01, the wildcard of the DNS
# zone) and is delivered into the add-on data directory; the renewal hook
# pushes the next one and restarts the add-on.
public_cert_lineage="${HAOS_SMART_EDGE_PUBLIC_CERT_LINEAGE:-/etc/letsencrypt/live/vpn-smartdns-dot}"
public_doh_port="${HAOS_SMART_EDGE_PUBLIC_DOH_PORT:-18054}"
public_dot_port="${HAOS_SMART_EDGE_PUBLIC_DOT_PORT:-18853}"
public_plain_port="${HAOS_SMART_EDGE_PUBLIC_PLAIN_PORT:-5354}"
public_cert_target="/data/certs/dot-fullchain.pem"
public_key_target="/data/certs/dot-privkey.pem"
public_canary_ip="${HAOS_SMART_EDGE_PUBLIC_CANARY_IP:-198.51.100.42}"
public_canary_script="$script_dir/smartdns-go/public-doh-canary.py"
panel_env_path="${VPN_PANEL_ENV_PATH:-/home/vpnuser/apps/vpn-panel/.env}"
# The panel serves the SmartDNS sync on the LAN; the copied loopback URL from
# server-100 is unreachable inside the add-on container.
smart_dns_sync_url="${HAOS_SMART_EDGE_SYNC_URL:-http://10.77.0.11:30130/api/internal/smart-dns/clients}"
transport_renderer="${HAOS_SMART_EDGE_TRANSPORT_RENDERER:-/usr/local/lib/vpn-panel/bp-haos}"
policy_exporter=/usr/local/lib/vpn-panel/bez-panel-server
standby_policy="${SMART_EDGE_STANDBY_POLICY_BIN:-$script_dir/smart-edge-standby-policy.sh}"
policy_helper=/usr/bin/apply-smartdns-policy.py

ssh_bin="${SSH_BIN:-ssh}"
tar_bin="${TAR_BIN:-tar}"
dig_bin="${DIG_BIN:-dig}"
curl_bin="${CURL_BIN:-curl}"
ssh_common=(-o BatchMode=yes -o ConnectTimeout=10)
backup_root="$haos_apps_root/.vpn-panel-backups/transparent-smart-edge"

acquire_apply_lock() {
    mkdir -p "$panel_dir/.tmp"
    umask 077
    exec {apply_lock_fd}>"$panel_dir/.tmp/smart-dns-apply.lock"
    flock -w 20 "$apply_lock_fd" || die "another Smart Edge apply is still running"
}

deployment_stamp() {
    printf '%s_%s_%s\n' "$(date -u +%Y%m%d_%H%M%S)" "$$" "$RANDOM"
}

usage() {
    printf 'Usage: %s --check | --staging | --update-live | --enable-public-dns | --disable-public-dns | --apply-policy | --apply-transport | --rollback RECEIPT | --rollback-transport STAMP\n' "$0" >&2
}

die() {
    printf 'ERROR: %s\n' "$*" >&2
    exit 2
}

valid_ipv4() {
    local value="$1" octet
    local -a octets
    [[ "$value" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || return 1
    IFS=. read -r -a octets <<<"$value"
    for octet in "${octets[@]}"; do
        (( octet >= 0 && octet <= 255 )) || return 1
    done
}

non_local_ipv4() {
    case "$1" in
        0.*|10.*|127.*|169.254.*|192.168.*) return 1 ;;
        172.1[6-9].*|172.2[0-9].*|172.3[0-1].*) return 1 ;;
    esac
}

with_smart_dns_public_edge_ip() {
    jq -c --arg edge_ipv4 "$smart_dns_public_edge_ip" --arg url "$smart_dns_sync_url" '.edge_ipv4 = $edge_ipv4 | .smartdns_sync_url = $url'
}

validate_inputs() {
    [[ "$haos_port" =~ ^[0-9]+$ ]] || die "invalid HAOS port"
    [[ "$policy_port" =~ ^[0-9]+$ ]] || die "invalid SmartDNS source port"
    [[ "$server44_port" =~ ^[0-9]+$ ]] || die "invalid server-44 port"
    [[ "$haos_target" =~ ^[A-Za-z0-9._@:-]+$ ]] || die "invalid HAOS target"
    [[ "$policy_target" =~ ^[A-Za-z0-9._@:-]+$ ]] || die "invalid SmartDNS source target"
    [[ "$server44_target" =~ ^[A-Za-z0-9._@:-]+$ ]] || die "invalid server-44 target"
    [[ "$haos_apps_root" =~ ^/[A-Za-z0-9._/-]+$ ]] || die "invalid HAOS apps root"
    [[ "$haos_data_root" =~ ^/[A-Za-z0-9._/-]+$ ]] || die "invalid HAOS data root"
    [[ "$policy_path" =~ ^/[A-Za-z0-9._/-]+$ ]] || die "invalid SmartDNS source path"
    [[ "$panel_policy_path" =~ ^/[A-Za-z0-9._/-]+$ ]] || die "invalid panel SmartDNS policy path"
    [[ "$server44_config" =~ ^/[A-Za-z0-9._/-]+$ ]] || die "invalid server-44 config path"
    [[ "$haos_helper_image" =~ ^[A-Za-z0-9._/:@-]+$ ]] || die "invalid helper image"
    valid_ipv4 "$smart_dns_public_edge_ip" || die "invalid public SmartDNS edge IPv4 address"
    local sync_pattern='^https?://[A-Za-z0-9._:/-]+(\?author=([A-Za-z0-9]{12}|[A-Za-z0-9]{4}-[A-Za-z0-9]{4}-[A-Za-z0-9]{4}))?$'
    [[ "$smart_dns_sync_url" =~ $sync_pattern ]] || die "invalid SmartDNS sync URL"
    non_local_ipv4 "$smart_dns_public_edge_ip" || die "public SmartDNS edge IPv4 address must not be local"
    if [[ ${1:-} != policy ]]; then
        [[ -x "$transport_renderer" ]] || die "HAOS transport renderer is not executable"
    fi
}

haos_ssh() {
    "$ssh_bin" "${ssh_common[@]}" -p "$haos_port" "$haos_target" "$@"
}

policy_ssh() {
    "$ssh_bin" "${ssh_common[@]}" -p "$policy_port" "$policy_target" "$@"
}

server44_ssh() {
    if [[ "$server44_port" == 22 ]]; then
        "$ssh_bin" "${ssh_common[@]}" "$server44_target" "$@"
    else
        "$ssh_bin" "${ssh_common[@]}" -p "$server44_port" "$server44_target" "$@"
    fi
}

supervisor_options_get() {
    haos_ssh "curl -fsS -H \"Authorization: Bearer \$SUPERVISOR_TOKEN\" 'http://supervisor/addons/$addon_slug/info' | jq -ec '.data.options'"
}

supervisor_options_set() {
    local options="$1"
    local payload
    # WAN DE uses 3128 + 10000; the private loopback must not collide with it.
    payload="$(jq -cn --argjson options "$options" '{options:($options + {singbox_internal_port:23128})}')"
    if [[ "${2:-}" == preserve ]]; then
        payload="$(jq -cn --argjson options "$options" '{options:$options}')"
    fi
    printf '%s\n' "$payload" | haos_ssh "curl -fsS -X POST -H \"Authorization: Bearer \$SUPERVISOR_TOKEN\" -H 'Content-Type: application/json' --data-binary @- 'http://supervisor/addons/$addon_slug/options' | jq -e '.result == \"ok\"' >/dev/null"
}

validate_local_source() {
    for command in "$ssh_bin" "$tar_bin" "$dig_bin" "$curl_bin" jq; do
        command -v "$command" >/dev/null || die "required command not found: $command"
    done
    [[ -d "$addon_source" ]] || die "add-on source missing: $addon_source"
    for file in Dockerfile config.yaml build.yaml rootfs/usr/bin/run.sh rootfs/usr/bin/prepare-singbox-config.sh; do
        [[ -s "$addon_source/$file" ]] || die "add-on source incomplete: $file"
    done
    bash -n "$addon_source/rootfs/usr/bin/"*.sh
    jq -e . "$addon_source/rootfs/etc/transparent-smart-edge/config.default.json" >/dev/null
    "$tar_bin" -C "$addon_source" -czf /dev/null .
}

run_check() {
    validate_inputs
    validate_local_source
    haos_ssh "test -n \"\$SUPERVISOR_TOKEN\" && command -v ha >/dev/null && command -v docker >/dev/null && command -v jq >/dev/null && command -v curl >/dev/null && docker info >/dev/null && ha store --help >/dev/null && ha apps --help >/dev/null"
    policy_ssh "test -s '$policy_path' && test -r '$policy_path' && test -s '$panel_policy_path' && jq -e '(.rules | type == \"array\")' '$panel_policy_path' >/dev/null"
    server44_ssh "sudo -n test -s '$server44_config'"
    printf 'CHECK OK: source, HAOS CLI/Docker, SmartDNS policy, and server-44 transport are readable; no remote state changed.\n'
}

remote_state() {
    haos_ssh "installed=0; running=0; if ha apps info '$addon_slug' >/dev/null 2>&1; then installed=1; if ha apps info '$addon_slug' 2>/dev/null | grep -Eiq 'state[^A-Za-z]+(started|running)'; then running=1; fi; fi; printf '%s %s\\n' \"\$installed\" \"\$running\""
}

remote_container() {
    haos_ssh "docker ps -a --format '{{.Names}}' | grep -Fx '$container_name' | head -n 1"
}

backup_data() {
    local _container="$1"
    local stamp="$2"
    haos_ssh "docker run --rm -i -e ADDON_SLUG='$addon_slug' -v '$haos_data_root:/apps-data' '$haos_helper_image' sh -s -- '$stamp'" <<'REMOTE'
set -eu
stamp="$1"
data="/apps-data/$ADDON_SLUG"
backup="$data/deploy-backups/$stamp"
test -d "$data"
test ! -e "$backup"
mkdir -p "$backup"
chmod 0700 "$backup"
for name in config.json singbox.json runtime-config.json options.json proxy-users.json; do
    if [ -e "$data/$name" ]; then
        cp -a "$data/$name" "$backup/$name"
        printf 'present\n' >"$backup/$name.state"
    else
        printf 'absent\n' >"$backup/$name.state"
    fi
done
REMOTE
}

restore_data() {
    local _container="$1"
    local stamp="$2"
    haos_ssh "docker run --rm -i -e ADDON_SLUG='$addon_slug' -v '$haos_data_root:/apps-data' '$haos_helper_image' sh -s -- '$stamp'" <<'REMOTE'
set -eu
stamp="$1"
data="/apps-data/$ADDON_SLUG"
backup="$data/deploy-backups/$stamp"
test -d "$backup"
for name in config.json singbox.json runtime-config.json options.json proxy-users.json; do
    # Old receipts predate proxy-user snapshots; never delete existing users
    # merely because that optional legacy receipt has no state entry.
    if [ "$name" = proxy-users.json ] && [ ! -f "$backup/$name.state" ]; then continue; fi
    state="$(cat "$backup/$name.state")"
    if [ "$state" = present ]; then
        cp -a "$backup/$name" "$data/$name"
    else
        rm -f "$data/$name"
    fi
done
REMOTE
}

install_source() {
    local stamp="$1"
    local installed_before="$2"
    local running_before="$3"
    local command
    command="docker run --rm -i -e DEPLOY_STAMP='$stamp' -e INSTALLED_BEFORE='$installed_before' -e RUNNING_BEFORE='$running_before' -v '$haos_apps_root:/apps' '$haos_helper_image' sh -eu -c '
source=/apps/$remote_source_name
receipt=/apps/.vpn-panel-backups/transparent-smart-edge/\$DEPLOY_STAMP
incoming=/apps/.$remote_source_name.incoming.\$DEPLOY_STAMP
test ! -e \"\$receipt\"
mkdir -p \"\$receipt\"
chmod 0700 \"\$receipt\"
printf "%s\\n" \"\$INSTALLED_BEFORE\" >\"\$receipt/installed.before\"
printf "%s\\n" \"\$RUNNING_BEFORE\" >\"\$receipt/running.before\"
if [ -d \"\$source\" ]; then
  mv \"\$source\" \"\$receipt/source.before\"
  printf "present\\n" >\"\$receipt/source.state\"
else
  printf "absent\\n" >\"\$receipt/source.state\"
fi
rollback_source() {
  [ ! -d \"\$incoming\" ] || mv \"\$incoming\" \"\$receipt/source.incoming.failed\"
  if [ -d \"\$receipt/source.before\" ] && [ ! -e \"\$source\" ]; then mv \"\$receipt/source.before\" \"\$source\"; fi
}
trap rollback_source EXIT INT TERM
mkdir \"\$incoming\"
tar -xzf - -C \"\$incoming\"
test -s \"\$incoming/Dockerfile\"
test -s \"\$incoming/config.yaml\"
test -s \"\$incoming/rootfs/usr/bin/run.sh\"
mv \"\$incoming\" \"\$source\"
trap - EXIT INT TERM
'"
    "$tar_bin" -C "$addon_source" -czf - . | haos_ssh "$command"
}

restore_source() {
    local receipt="$1"
    local command
    command="docker run --rm -i -v '$haos_apps_root:/apps' '$haos_helper_image' sh -eu -c '
source=/apps/$remote_source_name
receipt=/apps/${receipt#"$haos_apps_root/"}
test -d \"\$receipt\"
state=\$(cat \"\$receipt/source.state\")
if [ -d \"\$source\" ]; then mv \"\$source\" \"\$receipt/source.after\"; fi
if [ \"\$state\" = present ]; then
  test -d \"\$receipt/source.before\"
  mv \"\$receipt/source.before\" \"\$source\"
fi
'"
    haos_ssh "$command"
}

# panel_edge_auth_token returns the shared secret of the edge API. The panel
# keeps it in its own environment; the add-on receives it with the policy, so
# the same token works on every gateway of the fleet and no image carries a
# secret.
panel_edge_auth_token() {
    local token=""
    if [[ -r "$panel_env_path" ]]; then
        token="$(sed -n 's/^SMART_DNS_TOKEN=//p' "$panel_env_path" | tail -n1 | tr -d '"'\''[:space:]')"
    fi
    if [[ -z "$token" ]]; then
        token="$(policy_ssh "jq -r '.edgeAuth.token // empty' '$policy_path'")"
    fi
    [[ -n "$token" ]] || die "the edge auth token is not available"
    printf '%s' "$token"
}

canonical_policy_revision() {
    policy_ssh "'$policy_exporter' export-smart-dns-policy --file '$panel_policy_path' --revision"
}

assert_policy_revision() {
    local actual
    actual="$(canonical_policy_revision)" || return 1
    [[ "$actual" =~ ^[0-9a-f]{64}$ && "$actual" == "$1" ]] || {
        printf 'Canonical policy changed; stale apply refused.\n' >&2
        return 1
    }
}

policy_payload() {
    local token
    token="$(panel_edge_auth_token)" || return 1
    # Only the target helper's explicit policy whitelist may be projected.
    # Source listeners/upstreams/proxies never replace the target topology.
    policy_ssh "'$policy_exporter' export-smart-dns-policy --file '$panel_policy_path' | jq -ec --slurpfile base '$policy_path' --arg sync_url '$smart_dns_sync_url' '. as \$policy | \$base[0] | .rules = \$policy.rules | .policyRevision = \$policy.revision | (if .sync then .sync.url = \$sync_url else . end)'" |
        jq -ec --rawfile edge_token <(printf '%s' "$token") '.edgeAuth.token = $edge_token'
}

stream_policy() {
    local container="$1" stamp="$2"
    local identity_option="${3:-}"
    [[ -z "$identity_option" || "$identity_option" == --bootstrap-identity ]] || return 1
    policy_payload | haos_ssh "docker exec -i '$container' python3 '$policy_helper' --project-only $identity_option"
}

reload_runtime_policy() {
    local container="$1" revision="$2" previous="$3"
    policy_payload | haos_ssh "docker exec -i '$container' python3 '$policy_helper' --expected-revision '$revision' --previous-revision '$previous'"
}

run_policy_apply() {
    validate_inputs policy
    local container revision previous_haos previous_standby haos_status standby_status
    container="$(remote_container)"
    [[ -n "$container" ]] || die "Smart Edge container is absent"
    revision="$(canonical_policy_revision)"
    [[ "$revision" =~ ^[0-9a-f]{64}$ ]] || die "canonical policy revision is missing"
    [[ -z "${VPN_PANEL_EXPECTED_POLICY_REVISION:-}" || "$revision" == "$VPN_PANEL_EXPECTED_POLICY_REVISION" ]] || die "requested policy revision is stale"
    # Both targets must support authenticated revision readback before either
    # one is changed. Listener health alone is never an apply receipt.
    previous_haos="$(haos_ssh "docker exec '$container' python3 '$policy_helper' --status" | jq -er '.appliedPolicyRevision // ""')"
    previous_standby="$("$standby_policy" --status | jq -er '.appliedPolicyRevision // ""')"
    [[ -z "$previous_haos" || "$previous_haos" =~ ^[0-9a-f]{64}$ ]] || die "invalid HAOS applied revision"
    [[ -z "$previous_standby" || "$previous_standby" =~ ^[0-9a-f]{64}$ ]] || die "invalid standby applied revision"
    assert_policy_revision "$revision"
    haos_status="$(reload_runtime_policy "$container" "$revision" "$previous_haos")"
    assert_policy_revision "$revision"
    standby_status="$(policy_payload | "$standby_policy" --apply "$revision")"
    assert_policy_revision "$revision"
    jq -en --arg revision "$revision" --argjson haos "$haos_status" --argjson standby "$standby_status" \
        '$haos.appliedPolicyRevision == $revision and $standby.appliedPolicyRevision == $revision' >/dev/null
    printf 'POLICY_RECEIPT '
    jq -cn --arg revision "$revision" --argjson haos "$haos_status" --argjson standby "$standby_status" \
        '{revision:$revision,targets:{haos:{appliedPolicyRevision:$haos.appliedPolicyRevision},standby:{appliedPolicyRevision:$standby.appliedPolicyRevision}}}'
}

wait_transport_ready() {
    local container="$1" attempt attempts="${2:-120}"
    for attempt in $(seq 1 "$attempts"); do
        if haos_ssh "docker exec '$container' /usr/bin/healthcheck.sh >/dev/null 2>&1"; then
            return 0
        fi
        sleep 1
    done
    return 1
}

run_transport_apply() {
    run_check
    local stamp container options_before options_after rollback_needed=0 tme_code
    stamp="$(deployment_stamp)"
    container="$(remote_container)"
    [[ -n "$container" ]] || die "live add-on container is missing"
    options_before="$(supervisor_options_get)"
    options_after="$(jq -c '.singbox_outbound_tag = "world-auto" | .telegram_outbound_tag = "telegram-auto" | .lan_fi_proxy_outbound_tag = "fi-regional"' <<<"$options_before")"

    backup_data "$container" "$stamp"
    rollback_needed=1
    rollback_on_error() {
        local status="$?"
        trap - ERR INT TERM
        if [[ "$rollback_needed" == 1 ]]; then
            printf 'Transport apply failed; restoring data receipt %s\n' "$stamp" >&2
            restore_data "$container" "$stamp" >&2
            supervisor_options_set "$options_before" preserve >&2
            haos_ssh "ha apps restart '$addon_slug' >/dev/null" >&2
        fi
        exit "$status"
    }
    trap rollback_on_error ERR INT TERM

    # The installed Store app already owns the runtime schema and binaries.
    # Update only its private transport data/options; this path deliberately
    # avoids StoreManager.reload/AppManager.update when Supervisor blocks them.
    stream_transport "$container" "$stamp"
    supervisor_options_set "$options_after" preserve
    haos_ssh "ha apps restart '$addon_slug' >/dev/null"
    container="$(remote_container)"
    [[ -n "$container" ]] || return 1
    wait_transport_ready "$container" 180
    haos_ssh "curl -fsS -H \"Authorization: Bearer \$SUPERVISOR_TOKEN\" 'http://supervisor/addons/$addon_slug/info' | jq -e '.data.state == \"started\" and .data.options.singbox_outbound_tag == \"world-auto\" and .data.options.telegram_outbound_tag == \"telegram-auto\"' >/dev/null"
    assert_runtime_groups "$container"

    # Generate the DC TCP flow from a real LAN peer so OpenWrt PREROUTING
    # marks it and the active HAOS :12555 TPROXY rule receives it.
    for ip in 149.154.167.51 149.154.167.91 91.108.56.100; do
        server44_ssh "timeout 8 bash -c 'exec 3<>/dev/tcp/$ip/443'"
    done
    # The edge picks its upstream by measured health. On a cold start the first
    # connections pay the quarantine cost of the dead lanes before the live one
    # is reached, so a single probe measured the warm-up, not the transport.
    #
    # One warm-up connection with a full time budget first: it lets the edge
    # finish a whole candidate cycle (quarantining the dead lanes) instead of
    # aborting it mid-way, which would restart the cycle on every probe.
    server44_ssh "curl --noproxy '*' -4 -sS -o /dev/null --max-time 30 'https://t.me/s/durov'" || true
    # Then probe a bounded series: the transport passes when a probe succeeds,
    # and a genuinely dead transport still fails every probe.
    tme_code=""
    for attempt in 1 2 3 4; do
        tme_code="$(server44_ssh "curl --noproxy '*' -4 -sS -o /dev/null -w '%{http_code}' --connect-timeout 4 --max-time 20 'https://t.me/s/durov'" || true)"
        [[ -n "$tme_code" && "$tme_code" != 000 ]] && break
        sleep 5
    done
    [[ -n "$tme_code" && "$tme_code" != 000 ]]

    trap - ERR INT TERM
    rollback_needed=0
    printf 'TRANSPORT APPLY OK: Smart Edge uses world-auto; native Telegram uses the automatically verified route; web Telegram uses FI/DE failover; DC TCP passed and server-44 t.me/s returned HTTP %s.\n' "$tme_code"
    printf 'Data receipt: /data/deploy-backups/%s\nRollback: %s --rollback-transport %q\n' "$stamp" "$0" "$stamp"
}

run_transport_rollback() {
    local stamp="$1" container restored_options
    [[ "$stamp" =~ ^[0-9]{8}_[0-9]{6}(_[0-9]+_[0-9]+)?$ ]] || die "invalid transport receipt stamp"
    container="$(remote_container)"
    [[ -n "$container" ]] || die "live add-on container is missing"
    restore_data "$container" "$stamp"
    restored_options="$(haos_ssh "docker exec '$container' jq -ec . /data/options.json")"
    supervisor_options_set "$restored_options" preserve
    haos_ssh "ha apps restart '$addon_slug' >/dev/null"
    container="$(remote_container)"
    wait_transport_ready "$container"
    printf 'TRANSPORT ROLLBACK OK: restored data/options from /data/deploy-backups/%s.\n' "$stamp"
}

stream_bootstrap_proxy_users() {
    local container="$1" stamp="$2"
    # Explicit first-install recovery may import identity from the healthy
    # standby. Normal policy/transport upgrades preserve target credentials.
    "$standby_policy" --proxy-users | haos_ssh "docker exec -i '$container' sh -eu -c '
umask 077
candidate=/data/.proxy-users.candidate.$stamp
trap \"rm -f \\\"\$candidate\\\"\" EXIT INT TERM
cat >\"\$candidate\"
jq -e '\''(.users | type == \"array\") and (.users | length > 0) and all(.users[]; (.username | type == \"string\" and length > 0) and (.password | type == \"string\" and length > 0))'\'' \"\$candidate\" >/dev/null
mv -f \"\$candidate\" /data/proxy-users.json
trap - EXIT INT TERM
'"
}

render_transport() {
    local infra="${VPN_PANEL_INFRA_CONFIG:-$panel_dir/private/infrastructure.json}"
    if [[ -n "${VPN_PANEL_SECURE_CONFIG:-}" ]]; then
        VPN_PANEL_INFRA_CONFIG="$infra" "$transport_renderer" "--env-file=$panel_env_path"
    else
        sudo -n env VPN_PANEL_SECURE_CONFIG=/etc/vpn-panel/secure.json VPN_PANEL_INFRA_CONFIG="$infra" \
          "$transport_renderer" "--env-file=$panel_env_path"
    fi
}

stream_transport() {
    local container="$1"
    local stamp="$2"
    local importer="${3:-/usr/bin/prepare-singbox-config.sh}"
    local validator="${4:-/usr/bin/validate-singbox-config.sh}"
    server44_ssh "sudo -n cat -- '$server44_config'" | haos_ssh "docker exec -i '$container' sh -eu -c '
umask 077
candidate=/data/server44-source.$stamp.json.candidate.$stamp
trap \"rm -f \\\"\$candidate\\\"\" EXIT INT TERM
cat >\"\$candidate\"
jq -e '\''
  ([.outbounds[]? | select(.tag == \"de-regional\" and .type == \"urltest\" and (.outbounds | length) > 1)] | length) == 1
  and ([.outbounds[]? | select(.tag == \"us-regional\" and .type == \"urltest\" and (.outbounds | length) > 1)] | length) == 1
'\'' \"\$candidate\" >/dev/null
mv -f \"\$candidate\" /data/server44-source.$stamp.json
trap - EXIT INT TERM
'"
    haos_ssh "docker exec '$container' sh -eu -c 'trap \"rm -f /data/server44-source.$stamp.json\" EXIT INT TERM; VALIDATOR_BIN=\"$validator\" \"$importer\" /data/server44-source.$stamp.json de-regional /data/singbox.json 23128 us-regional'"
    render_transport < <(haos_ssh "docker exec '$container' cat /data/singbox.json") | haos_ssh "docker exec -i '$container' sh -eu -c '
umask 077
candidate=/data/singbox.json.finland.$stamp
trap \"rm -f \\\"\$candidate\\\"\" EXIT INT TERM
cat >\"\$candidate\"
jq -e '\''([.outbounds[]? | select(.tag == \"fi-helsinki\" and .type == \"vless\" and .tls.reality.enabled == true)] | length) == 1'\'' \"\$candidate\" >/dev/null
/usr/bin/sing-box check -c \"\$candidate\" >/dev/null
chmod 0600 \"\$candidate\"
mv -f \"\$candidate\" /data/singbox.json
trap - EXIT INT TERM
'"
}

install_candidate_transport_helpers() {
    local container="$1" stamp="$2" helper
    haos_ssh "docker exec '$container' install -d -m 0700 '/data/deploy-candidate-$stamp'"
    for helper in prepare-singbox-config.sh validate-singbox-config.sh; do
        cat "$addon_source/rootfs/usr/bin/$helper" | haos_ssh "docker exec -i '$container' sh -eu -c 'umask 077; cat >\"/data/deploy-candidate-$stamp/$helper\"; chmod 0700 \"/data/deploy-candidate-$stamp/$helper\"'"
    done
}

assert_runtime_groups() {
    local container="$1"
    haos_ssh "docker exec '$container' jq -e '
      ([.outbounds[]? | select(.tag == \"de-regional\" and .type == \"urltest\" and (.outbounds | length) > 1)] | length) == 1
      and ([.outbounds[]? | select(.tag == \"us-regional\" and .type == \"urltest\" and (.outbounds | length) > 1)] | length) == 1
      and ([.outbounds[]? | select(.tag == \"fi-helsinki\" and .type == \"vless\" and .tls.reality.enabled == true)] | length) == 1
      and ([.outbounds[]? | select(.tag == \"fi-cdn\" and .type == \"vless\" and .transport.type == \"ws\")] | length) == 1
      and ([.outbounds[]? | select(.tag == \"fi-cdn2\" and .type == \"vless\" and .transport.type == \"ws\")] | length) == 1
      and ([.outbounds[]? | select(.tag == \"fi-regional\" and .type == \"urltest\" and (.outbounds | length) > 1 and ((.outbounds | index(\"fi-helsinki\")) != null) and ((.outbounds | index(\"fi-cdn\")) != null) and ((.outbounds | index(\"fi-cdn2\")) != null))] | length) == 1
      and ([.outbounds[]? | select(.tag == \"world-auto\" and .type == \"urltest\" and (.outbounds | length) > 5 and ((.outbounds | index(\"fi-helsinki\")) != null) and ((.outbounds | index(\"fi-cdn\")) != null) and ((.outbounds | index(\"fi-cdn2\")) != null) and ((.outbounds | index(\"fi-regional\")) == null))] | length) == 1
      and ([.outbounds[]? | select(.tag == \"telegram-auto\" and .type == \"urltest\" and (.outbounds | length) > 1 and ((.outbounds | index(\"fi-helsinki\")) != null) and ((.outbounds | index(\"fi-regional\")) == null))] | length) == 1
      and .route.final == \"world-auto\"
      and ([.route.rules[]? | select(.outbound == \"telegram-route\" and ((.inbound // []) | index(\"telegram-tproxy\")))] | length) == 1
      and ([.route.rules[]? | select(.outbound == \"telegram-auto\" and ((.inbound // []) | index(\"transparent-edge-http\")) and ((.domain_suffix // []) | index(\"t.me\")))] | length) == 1
      and ([.route.rules[]? | select(.outbound == \"fi-regional\" and ((.inbound // []) | index(\"lan-fi-http\")))] | length) == 1
      and ([.route.rules[]? | select(.outbound == \"direct\" and ((.inbound // []) | index(\"lan-ru-http\")))] | length) == 1
      and ([.inbounds[]? | select(.tag == \"lan-us-http\" and .listen_port == 3127 and ((.users // []) | length) == 0)] | length) == 1
      and ([.inbounds[]? | select(.tag == \"lan-de-http\" and .listen_port == 3128 and ((.users // []) | length) == 0)] | length) == 1
      and ([.inbounds[]? | select(.tag == \"lan-fi-http\" and .listen_port == 3126 and ((.users // []) | length) == 0)] | length) == 1
      and ([.inbounds[]? | select(.tag == \"lan-world-http\" and .listen_port == 3125 and ((.users // []) | length) == 0)] | length) == 1
      and ([.inbounds[]? | select(.tag == \"wan-world-http\" and .listen_port == 13125 and (.users | length) > 0)] | length) == 1
      and ([.route.rules[]? | select(.outbound == \"world-auto\" and ((.inbound // []) | index(\"lan-world-http\")))] | length) == 1
      and ([.inbounds[]? | select(.tag == \"lan-ru-http\" and .listen_port == 3130 and ((.users // []) | length) == 0)] | length) == 1
      and ([.inbounds[]? | select(.tag == \"wan-us-http\" and .listen_port == 13127 and (.users | length) > 0)] | length) == 1
      and ([.inbounds[]? | select(.tag == \"wan-de-http\" and .listen_port == 13128 and (.users | length) > 0)] | length) == 1
      and ([.inbounds[]? | select(.tag == \"wan-fi-http\" and .listen_port == 13126 and (.users | length) > 0)] | length) == 1
      and ([.inbounds[]? | select(.tag == \"wan-ru-http\" and .listen_port == 13130 and (.users | length) > 0)] | length) == 1
    ' /data/singbox-runtime.json >/dev/null"
}

restore_transaction() {
    local receipt="$1"
    local installed_before="$2"
    local running_before="$3"
    local stamp="${receipt##*/}"
    local container options_before=""
    container="$(remote_container || true)"
    if [[ -n "$container" ]]; then
        options_before="$(haos_ssh "docker run --rm -v '$haos_data_root:/apps-data' '$haos_helper_image' sh -c 'backup=/apps-data/$addon_slug/deploy-backups/$stamp/options.json; if test -f \"\$backup\"; then cat \"\$backup\"; fi'" || true)"
        restore_data "$container" "$stamp" || true
    fi
    restore_source "$receipt" || true
    haos_ssh "ha store reload >/dev/null" || true
    if [[ "$installed_before" == 1 ]]; then
        haos_ssh "ha apps update '$addon_slug' >/dev/null" || true
        container="$(remote_container || true)"
        if [[ -n "$container" && -n "$options_before" ]]; then
            supervisor_options_set "$options_before" preserve || true
        fi
        if [[ "$running_before" == 1 ]]; then
            haos_ssh "ha apps start '$addon_slug' >/dev/null" || true
        else
            haos_ssh "ha apps stop '$addon_slug' >/dev/null" || true
        fi
    else
        haos_ssh "ha apps stop '$addon_slug' >/dev/null 2>&1 || true"
    fi
}

# --- public DNS -------------------------------------------------------------
# public_dns_options projects the public profile onto the add-on options. The
# certificate paths point into the add-on data directory: the files are
# delivered there by stream_public_certs.
public_dns_options() {
    local enabled="$1"
    jq -c --argjson enabled "$enabled" \
        --argjson doh "$public_doh_port" \
        --argjson dot "$public_dot_port" \
        --argjson plain "$public_plain_port" \
        --arg cert "$public_cert_target" \
        --arg key "$public_key_target" '
        .public_dns_enabled = $enabled
        | .public_doh_port = $doh
        | .public_dot_port = $dot
        | .public_plain_port = $plain
        | .public_tls_cert_file = (if $enabled == true then $cert else "" end)
        | .public_tls_key_file = (if $enabled == true then $key else "" end)
    '
}

# stream_public_certs delivers the certificate and the private key into the
# add-on data directory. The key never appears in an argument or in a log
# line: it goes through the standard input of the remote command.
stream_public_certs() {
    local container="$1"
    [[ -s "$public_cert_lineage/fullchain.pem" ]] || die "missing public certificate: $public_cert_lineage/fullchain.pem"
    [[ -s "$public_cert_lineage/privkey.pem" ]] || die "missing public private key: $public_cert_lineage/privkey.pem"
    haos_ssh "docker exec '$container' mkdir -p /data/certs"
    "$ssh_bin" "${ssh_common[@]}" -p "$haos_port" "$haos_target" \
        "docker exec -i '$container' sh -c 'umask 077; cat > $public_key_target'" \
        <"$public_cert_lineage/privkey.pem"
    "$ssh_bin" "${ssh_common[@]}" -p "$haos_port" "$haos_target" \
        "docker exec -i '$container' sh -c 'umask 022; cat > $public_cert_target'" \
        <"$public_cert_lineage/fullchain.pem"
    haos_ssh "docker exec '$container' sh -c 'test -s $public_cert_target && test -s $public_key_target'"
}

wait_for_public_listeners() {
    local attempt
    for attempt in $(seq 1 60); do
        if haos_ssh "ss -lnt | grep -q ':$public_doh_port ' && ss -lnt | grep -q ':$public_dot_port '"; then
            return 0
        fi
        sleep 1
    done
    die "the public listeners did not come up"
}

# verify_public_dns proves the whole public path of the edge:
#   * the DoH listener answers over TLS with the public edge alias;
#   * the client behind the PROXY header is attributed to that address and not
#     to the SNI router, which is the reason the header exists;
#   * the plain DNS listener answers with the public alias;
#   * the local listener still answers with the LAN alias for the panel API.
verify_public_dns() {
    local public_ipv4 token attributed
    public_ipv4="$(policy_ssh "jq -r '.edgeProfiles.public.ipv4 // empty' '$policy_path'")"
    [[ -n "$public_ipv4" ]] || die "the panel policy does not carry the public edge IPv4"
    haos_ssh "curl -fsS -H \"Authorization: Bearer \$SUPERVISOR_TOKEN\" 'http://supervisor/addons/$addon_slug/info' | jq -e --argjson doh '$public_doh_port' --argjson dot '$public_dot_port' --argjson plain '$public_plain_port' '.data.state == \"started\" and .data.options.public_dns_enabled == true and .data.options.public_doh_port == \$doh and .data.options.public_dot_port == \$dot and .data.options.public_plain_port == \$plain' >/dev/null"
    wait_for_public_listeners
    python3 "$public_canary_script" --mode public --host 10.77.0.12 --port "$public_doh_port" \
        --expect "$public_ipv4" --proxy-source "$public_canary_ip"
    python3 "$public_canary_script" --mode local --host 10.77.0.12 --port 18053 \
        --expect "$smart_dns_public_edge_ip"
    "$dig_bin" @10.77.0.12 -p "$public_plain_port" chatgpt.com A +short +time=3 +tries=1 | grep -Fx "$public_ipv4" >/dev/null
    token="$(panel_edge_auth_token)"
    attributed="$(curl -fsS --max-time 10 --config <(printf 'header = "X-Edge-Auth-Token: %s"\n' "$token") \
        "http://10.77.0.12:18053/edge-allowlist" | jq -r --arg ip "$public_canary_ip" '.allowed[]? | select(.ip == $ip) | .ip')"
    [[ "$attributed" == "$public_canary_ip" ]] || die "the public DoH did not attribute the client behind the PROXY header"
}

run_enable_public_dns() {
    run_check
    local container options_before options_after
    container="$(remote_container)"
    [[ -n "$container" ]] || die "the add-on container is missing"
    options_before="$(supervisor_options_get)"
    options_after="$(public_dns_options true <<<"$options_before")"
    stream_public_certs "$container"
    supervisor_options_set "$options_after"
    haos_ssh "ha apps restart '$addon_slug' >/dev/null"
    verify_public_dns
    printf 'PUBLIC DNS OK: the edge serves DoH :%s, DoT :%s and plain DNS :%s; the client behind the PROXY header was attributed.\n' \
        "$public_doh_port" "$public_dot_port" "$public_plain_port"
    printf 'Rollback: %s --disable-public-dns\n' "$0"
}

run_disable_public_dns() {
    run_check
    local container options_before options_after
    container="$(remote_container)"
    [[ -n "$container" ]] || die "the add-on container is missing"
    options_before="$(supervisor_options_get)"
    options_after="$(public_dns_options false <<<"$options_before")"
    supervisor_options_set "$options_after"
    haos_ssh "ha apps restart '$addon_slug' >/dev/null"
    haos_ssh "curl -fsS -H \"Authorization: Bearer \$SUPERVISOR_TOKEN\" 'http://supervisor/addons/$addon_slug/info' | jq -e '.data.options.public_dns_enabled == false' >/dev/null"
    printf 'PUBLIC DNS DISABLED: the edge serves the LAN resolver only.\n'
}

run_staging() {
    run_check
    local stamp receipt state installed_before running_before container_before container rollback_needed=0 final_options existing_lan_dns_peers='[]'
    stamp="$(deployment_stamp)"
    receipt="$backup_root/$stamp"
    state="$(remote_state)"
    read -r installed_before running_before <<<"$state"
    [[ "$installed_before" =~ ^[01]$ && "$running_before" =~ ^[01]$ ]] || die "unable to read HAOS add-on state"

    container_before="$(remote_container || true)"
    if [[ "$installed_before" == 1 ]]; then
        existing_lan_dns_peers="$(supervisor_options_get | jq -c '.lan_dns_peers // []')"
    fi
    if [[ -n "$container_before" ]]; then
        backup_data "$container_before" "$stamp"
    fi
    install_source "$stamp" "$installed_before" "$running_before"
    rollback_needed=1
    rollback_on_error() {
        local status="$?"
        trap - ERR INT TERM
        if [[ "$rollback_needed" == 1 ]]; then
            printf 'Staging failed; restoring receipt %s\n' "$receipt" >&2
            restore_transaction "$receipt" "$installed_before" "$running_before" >&2
        fi
        exit "$status"
    }
    trap rollback_on_error ERR INT TERM

    haos_ssh "ha store reload >/dev/null"
    if [[ "$installed_before" == 1 ]]; then
        haos_ssh "ha apps update '$addon_slug' >/dev/null"
    else
        haos_ssh "ha apps install '$addon_slug' >/dev/null"
    fi
    local bootstrap_options
    bootstrap_options="$(printf '%s' '{"dns_listen_host":"0.0.0.0","dns_port":1053,"doh_port":18053,"edge_listen_host":"0.0.0.0","edge_port":10443,"singbox_internal_port":13128,"singbox_outbound_tag":"world-auto","telegram_outbound_tag":"telegram-auto","require_singbox_config":false,"telegram_tproxy_enabled":true,"telegram_tproxy_port":12555,"lan_world_proxy_enabled":true,"lan_world_proxy_port":3125,"lan_world_proxy_outbound_tag":"world-auto","lan_us_proxy_enabled":true,"lan_us_proxy_port":3127,"lan_us_proxy_outbound_tag":"us-regional","lan_de_proxy_enabled":true,"lan_de_proxy_port":3128,"lan_de_proxy_outbound_tag":"de-regional","lan_fi_proxy_enabled":true,"lan_fi_proxy_port":3126,"lan_fi_proxy_outbound_tag":"fi-regional","lan_ru_proxy_enabled":true,"lan_ru_proxy_port":3130,"lan_ru_proxy_outbound_tag":"direct","public_dns_enabled":false,"public_doh_port":18054,"public_dot_port":18853,"public_plain_port":5354,"public_tls_cert_file":"","public_tls_key_file":"","lan_dns_peers":[]}' | with_smart_dns_public_edge_ip)"
    bootstrap_options="$(jq -c --argjson peers "$existing_lan_dns_peers" '.lan_dns_peers = $peers' <<<"$bootstrap_options")"
    if [[ "$installed_before" == 0 ]]; then
        # First start must create its target-owned base before private policy
        # and proxy users can be streamed into the new container.
        bootstrap_options="$(jq '.lan_world_proxy_enabled=false | .lan_us_proxy_enabled=false | .lan_de_proxy_enabled=false | .lan_fi_proxy_enabled=false | .lan_ru_proxy_enabled=false | .telegram_tproxy_enabled=false' <<<"$bootstrap_options")"
    fi
    supervisor_options_set "$bootstrap_options"
    haos_ssh "ha apps start '$addon_slug' >/dev/null 2>&1 || ha apps restart '$addon_slug' >/dev/null"
    container="$(remote_container)"
    [[ -n "$container" ]] || return 1
    if [[ -z "$container_before" ]]; then
        backup_data "$container" "$stamp"
    fi

    if [[ "$installed_before" == 0 ]]; then stream_bootstrap_proxy_users "$container" "$stamp"; fi
    stream_policy "$container" "$stamp" --bootstrap-identity
    stream_transport "$container" "$stamp"
    final_options="$(printf '%s' '{"dns_listen_host":"0.0.0.0","dns_port":1053,"doh_port":18053,"edge_listen_host":"0.0.0.0","edge_port":10443,"singbox_internal_port":13128,"singbox_outbound_tag":"world-auto","telegram_outbound_tag":"telegram-auto","require_singbox_config":true,"telegram_tproxy_enabled":true,"telegram_tproxy_port":12555,"lan_world_proxy_enabled":true,"lan_world_proxy_port":3125,"lan_world_proxy_outbound_tag":"world-auto","lan_us_proxy_enabled":true,"lan_us_proxy_port":3127,"lan_us_proxy_outbound_tag":"us-regional","lan_de_proxy_enabled":true,"lan_de_proxy_port":3128,"lan_de_proxy_outbound_tag":"de-regional","lan_fi_proxy_enabled":true,"lan_fi_proxy_port":3126,"lan_fi_proxy_outbound_tag":"fi-regional","lan_ru_proxy_enabled":true,"lan_ru_proxy_port":3130,"lan_ru_proxy_outbound_tag":"direct","public_dns_enabled":false,"public_doh_port":18054,"public_dot_port":18853,"public_plain_port":5354,"public_tls_cert_file":"","public_tls_key_file":"","lan_dns_peers":[]}' | with_smart_dns_public_edge_ip)"
    final_options="$(jq -c --argjson peers "$existing_lan_dns_peers" '.lan_dns_peers = $peers' <<<"$final_options")"
    supervisor_options_set "$final_options"
    haos_ssh "ha apps restart '$addon_slug' >/dev/null"
    haos_ssh "curl -fsS -H \"Authorization: Bearer \$SUPERVISOR_TOKEN\" 'http://supervisor/addons/$addon_slug/info' | jq -e '.data.state == \"started\" and .data.options.require_singbox_config == true and .data.options.dns_port == 1053 and .data.options.edge_port == 10443' >/dev/null"

    "$dig_bin" @10.77.0.12 -p 1053 chatgpt.com A +short +time=3 +tries=1 | grep -Fx "$smart_dns_public_edge_ip" >/dev/null
    "$dig_bin" @10.77.0.12 -p 1053 chatgpt.com A +tcp +short +time=3 +tries=1 | grep -Fx "$smart_dns_public_edge_ip" >/dev/null
    local code
    code="$("$curl_bin" --noproxy '*' -4 -sS -o /dev/null -w '%{http_code}' --connect-timeout 4 --max-time 20 --resolve chatgpt.com:10443:10.77.0.12 https://chatgpt.com:10443/ || true)"
    [[ -n "$code" && "$code" != 000 ]]

    trap - ERR INT TERM
    rollback_needed=0
    printf 'STAGING OK: DNS 10.77.0.12:1053 synthesized %s and TLS traversed 10.77.0.12:10443 (HTTP %s).\n' "$smart_dns_public_edge_ip" "$code"
    printf 'Receipt: %s\nRollback: %s --rollback %q\n' "$receipt" "$0" "$receipt"
}

run_live_update() {
    run_check
    local stamp receipt state installed_before running_before container options_before options_after dns_port edge_port rollback_needed=0
    stamp="$(deployment_stamp)"
    receipt="$backup_root/$stamp"
    state="$(remote_state)"
    read -r installed_before running_before <<<"$state"
    [[ "$installed_before" == 1 && "$running_before" == 1 ]] || die "live update requires the installed add-on to be running"
    container="$(remote_container)"
    [[ -n "$container" ]] || die "live add-on container is missing"
    options_before="$(supervisor_options_get)"
    dns_port="$(jq -er '.dns_port' <<<"$options_before")"
    edge_port="$(jq -er '.edge_port' <<<"$options_before")"
    options_after="$(jq -c --arg smart_dns_public_edge_ip "$smart_dns_public_edge_ip" '
      .edge_ipv4 = $smart_dns_public_edge_ip
      | .singbox_outbound_tag = "world-auto"
      | .telegram_outbound_tag = "telegram-auto"
      | .require_singbox_config = true
      | .telegram_tproxy_enabled = true
      | .telegram_tproxy_port = 12555
      | .lan_us_proxy_enabled = true
      | .lan_us_proxy_port = 3127
      | .lan_us_proxy_outbound_tag = "us-regional"
      | .lan_de_proxy_enabled = true
      | .lan_de_proxy_port = 3128
      | .lan_de_proxy_outbound_tag = "de-regional"
      | .lan_fi_proxy_enabled = true
      | .lan_fi_proxy_port = 3126
      | .lan_fi_proxy_outbound_tag = "fi-regional"
      | .lan_ru_proxy_enabled = true
      | .lan_ru_proxy_port = 3130
      | .lan_ru_proxy_outbound_tag = "direct"
      | .lan_world_proxy_enabled = true
      | .lan_world_proxy_port = 3125
      | .lan_world_proxy_outbound_tag = "world-auto"
    ' <<<"$options_before")"

    backup_data "$container" "$stamp"
    install_candidate_transport_helpers "$container" "$stamp"
    stream_transport "$container" "$stamp" "/data/deploy-candidate-$stamp/prepare-singbox-config.sh" "/data/deploy-candidate-$stamp/validate-singbox-config.sh"
    haos_ssh "docker exec '$container' rm -f '/data/deploy-candidate-$stamp/prepare-singbox-config.sh' '/data/deploy-candidate-$stamp/validate-singbox-config.sh' && docker exec '$container' rmdir '/data/deploy-candidate-$stamp'"
    install_source "$stamp" "$installed_before" "$running_before"
    rollback_needed=1
    rollback_on_error() {
        local status="$?"
        trap - ERR INT TERM
        if [[ "$rollback_needed" == 1 ]]; then
            printf 'Live update failed; restoring receipt %s\n' "$receipt" >&2
            restore_transaction "$receipt" "$installed_before" "$running_before" >&2
        fi
        exit "$status"
    }
    trap rollback_on_error ERR INT TERM

    haos_ssh "ha store reload >/dev/null"
    supervisor_options_set "$options_after"
    haos_ssh "ha apps update '$addon_slug' >/dev/null"
    # The pre-update schema may discard newly introduced keys. Re-apply the
    # exact merged options after the new app schema is installed.
    supervisor_options_set "$options_after"
    container="$(remote_container)"
    [[ -n "$container" ]] || return 1
    stream_policy "$container" "$stamp"
    stream_transport "$container" "$stamp"
    haos_ssh "ha apps restart '$addon_slug' >/dev/null"
    haos_ssh "curl -fsS -H \"Authorization: Bearer \$SUPERVISOR_TOKEN\" 'http://supervisor/addons/$addon_slug/info' | jq -e --argjson dns '$dns_port' --argjson edge '$edge_port' '.data.state == \"started\" and .data.options.require_singbox_config == true and .data.options.dns_port == \$dns and .data.options.edge_port == \$edge' >/dev/null"
    assert_runtime_groups "$container"

    "$dig_bin" @10.77.0.12 -p "$dns_port" youtube.com A +short +time=3 +tries=1 | grep -Fx "$smart_dns_public_edge_ip" >/dev/null
    local code
    code="$("$curl_bin" --noproxy '*' -4 -sS -o /dev/null -w '%{http_code}' --connect-timeout 4 --max-time 25 --resolve "youtube.com:$edge_port:10.77.0.12" "https://youtube.com:$edge_port/" || true)"
    [[ -n "$code" && "$code" != 000 ]]
    local lan_code
    lan_code="$(server44_ssh "curl --noproxy '*' -4 -sS -o /dev/null -w '%{http_code}' --connect-timeout 4 --max-time 25 --resolve 'youtube.com:443:$smart_dns_public_edge_ip' 'https://youtube.com/'" || true)"
    [[ -n "$lan_code" && "$lan_code" != 000 ]]

    trap - ERR INT TERM
    rollback_needed=0
    printf 'LIVE UPDATE OK: preserved DNS :%s / edge :%s, SmartDNS alias %s, automatically verified Telegram lane active, direct-edge HTTP %s, LAN-alias HTTP %s.\n' "$dns_port" "$edge_port" "$smart_dns_public_edge_ip" "$code" "$lan_code"
    printf 'Receipt: %s\nRollback: %s --rollback %q\n' "$receipt" "$0" "$receipt"
}

run_rollback() {
    local receipt="$1"
    [[ "$receipt" =~ ^${backup_root//./\\.}/[0-9]{8}_[0-9]{6}(_[0-9]+_[0-9]+)?$ ]] || die "invalid rollback receipt"
    local metadata installed_before running_before
    metadata="$(haos_ssh "docker run --rm -v '$haos_apps_root:/apps' '$haos_helper_image' sh -eu -c 'receipt=/apps/${receipt#"$haos_apps_root/"}; printf \"%s %s\\n\" \"\$(cat \"\$receipt/installed.before\")\" \"\$(cat \"\$receipt/running.before\")\"'")"
    read -r installed_before running_before <<<"$metadata"
    restore_transaction "$receipt" "$installed_before" "$running_before"
    printf 'ROLLBACK OK: restored source/data/options/run state from %s; a newly installed add-on is stopped, not uninstalled.\n' "$receipt"
}

case "${1:-}" in
    --check|""|--help) ;;
    *) acquire_apply_lock ;;
esac

case "${1:-}" in
    --check)
        run_check
        ;;
    --staging)
        run_staging
        ;;
    --update-live)
        run_live_update
        ;;
    --enable-public-dns)
        run_enable_public_dns
        ;;
    --disable-public-dns)
        run_disable_public_dns
        ;;
    --apply-policy)
        run_policy_apply
        ;;
    --apply-transport)
        run_transport_apply
        ;;
    --rollback)
        [[ -n "${2:-}" ]] || { usage; exit 2; }
        run_rollback "$2"
        ;;
    --rollback-transport)
        [[ -n "${2:-}" ]] || { usage; exit 2; }
        run_transport_rollback "$2"
        ;;
    *)
        usage
        exit 2
        ;;
esac
