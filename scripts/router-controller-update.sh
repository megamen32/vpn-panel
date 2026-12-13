#!/usr/bin/env bash
# Replace only an existing router decision loop. Planner installation, edge
# configuration and DNS/public-ingress migration have separate entrypoints.
set -euo pipefail
script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
panel_dir="$(cd "$script_dir/.." && pwd)"
kind="${1:?usage: router-controller-update.sh telegram|smart-edge ROUTER [POLICY_REVISION]}"
router="${2:?router required}"
policy_revision="${3:-}"
revision="${BEZ_PLAN_DEPLOY_REVISION:-$(git -C "$panel_dir" rev-parse --verify HEAD^{commit})}"
die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
[[ "$router" =~ ^[A-Za-z0-9_.@:-]+$ && "$revision" =~ ^[0-9a-f]{40}$ ]] || die 'invalid router or source revision'
case "$kind" in
  telegram)
    source_script="$panel_dir/deploy/router/telegram-transparent-lane.sh"
    source_init="$panel_dir/deploy/router/telegram-transparent-lane.init"
    ;;
  smart-edge)
    source_script="$panel_dir/deploy/router/transparent-smart-edge/failover.sh"
    source_init="$panel_dir/deploy/router/transparent-smart-edge/failover.init"
    [[ "$policy_revision" =~ ^[0-9a-f]{64}$ ]] || die 'exact canonical SmartDNS policy revision required'
    ;;
  *) die 'unknown controller' ;;
esac
hash() {
  python3 - "$1" <<'PY'
import hashlib,pathlib,sys
p=pathlib.Path(sys.argv[1])
assert p.is_file() and not p.is_symlink(), 'nonregular source artifact'
print(hashlib.sha256(p.read_bytes()).hexdigest())
PY
}
script_sha="$(hash "$source_script")"
init_sha="$(hash "$source_init")"
helper_sha="$(hash "$panel_dir/deploy/shared/bez-plan-adapter.sh")"
sh -n "$source_script"
sh -n "$source_init"
ssh_opts=(-o BatchMode=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=5)

# This is a fresh read of both authenticated consumers, not a bypass Boolean.
# The caller obtains the expected revision from the canonical policy exporter.
verify_policy_consumers() {
  [[ "$kind" == smart-edge ]] || return 0
  local primary backup
  primary="$(ssh "${ssh_opts[@]}" -p 2228 root@10.77.0.12 'docker exec app_00000000_bezrabotnyi_transparent_smart_edge python3 /usr/bin/apply-smartdns-policy.py --status' | python3 -c 'import json,sys; print(json.load(sys.stdin)["appliedPolicyRevision"])')"
  backup="$(ssh "${ssh_opts[@]}" vpnuser@10.77.0.40 'sudo -n docker exec vpn-smart-edge-standby python3 /usr/bin/apply-smartdns-policy.py --status' | python3 -c 'import json,sys; print(json.load(sys.stdin)["appliedPolicyRevision"])')"
  [[ "$primary" == "$policy_revision" && "$backup" == "$policy_revision" ]] || die 'SmartDNS applied policy changed; controller update refused'
}
verify_policy_consumers
bash "$script_dir/verify-router-planner.sh" "$router"
local_stage="$(mktemp -d "${TMPDIR:-/tmp}/router-controller-update.XXXXXX")"
remote_stage=
cleanup() {
  if [[ -n "$remote_stage" ]]; then ssh "${ssh_opts[@]}" "$router" "rm -rf '$remote_stage'" >/dev/null 2>&1 || true; fi
  rm -rf "$local_stage"
}
trap cleanup EXIT
cat >"$local_stage/transaction.sh" <<'REMOTE'
set -eu
operation=$1 kind=$2 revision=$3 helper_sha=$4
shift 4
case "$kind" in
  telegram) name=telegram-transparent-lane; watch=--watchdog; state_dir=/var/run/vpn-panel-telegram-lane ;;
  smart-edge) name=smart-edge-failover; watch=--watch; state_dir=/var/run/vpn-panel-smart-edge-failover ;;
  *) exit 2 ;;
esac
controller=/usr/sbin/$name
init=/etc/init.d/$name
binary=/usr/bin/bez-plan
helper=/usr/lib/vpn-panel/plan-adapter.sh
pool=/usr/lib/vpn-panel-smart-dns-pool.sh
public_ingress=/usr/sbin/public-ingress-failover
hash() {
  if [ -L "$1" ] || { [ -e "$1" ] && [ ! -f "$1" ]; }; then return 1; fi
  if [ -f "$1" ]; then sha256sum "$1" | cut -d' ' -f1; else printf 'absent\n'; fi
}
text_hash() { printf '%s\n' "$1" | sha256sum | cut -d' ' -f1; }
validate_state_paths() {
  for file in planner.json state status; do
    state_hash=$(hash "$state_dir/$file") || return 1
  done
}
source_admission() {
  binary_hash=$(hash "$binary") && current_helper=$(hash "$helper") || return 1
  [ -x "$binary" ] && [ "$current_helper" = "$helper_sha" ] && [ "$binary_hash" != absent ] || return 1
  metadata=$("$binary" engine-version --json) || return 1
  [ "$(printf '%s' "$metadata" | jsonfilter -e '@.schema_version')" = 1 ] || return 1
  [ "$(printf '%s' "$metadata" | jsonfilter -e '@.source_revision')" = "$revision" ] || return 1
  for family in local_repair dual_edge; do
    printf '%s' "$metadata" | jsonfilter -e '@.families[*]' | grep -Fxq "$family" || return 1
  done
}
running() {
  service=$(ubus call service list "{\"name\":\"$name\"}") || return 1
  [ "$(printf '%s' "$service" | jsonfilter -e '@.*.instances.*.running')" = true ] &&
    [ "$(printf '%s' "$service" | jsonfilter -e '@.*.instances.*.command[0]')" = "$controller" ] &&
    [ "$(printf '%s' "$service" | jsonfilter -e '@.*.instances.*.command[1]')" = "$watch" ]
}
wait_running() {
  attempt=0
  until running; do
    attempt=$((attempt + 1)); [ "$attempt" -lt 10 ] || return 1
    sleep 1
  done
}
lane_readback() {
  routes=$(ip -4 route show table 100 | LC_ALL=C sort) || return 1
  printf '%s\n' "$routes" | awk '
    { lan=0; for(i=1;i<NF;i++) if($i=="dev" && $(i+1)=="br-lan") lan=1
      if(lan && $1=="default" && $2=="via" && $3=="10.77.0.12") def=1
      if(lan && $1=="10.77.0.0/24") connected=1 }
    END { exit !(def && connected) }' || return 1
  rules=$(ip -4 rule show | LC_ALL=C sort) || return 1
  printf '%s\n' "$rules" | grep -Eq '^1000:.*fwmark 0x1/0xff.*lookup 100' || return 1
}
manifest() {
  [ -x "$controller" ] && [ -x "$init" ] || return 1
  [ "$(hash /etc/config/firewall)" != absent ] && [ "$(hash /etc/config/dhcp)" != absent ] || return 1
  [ -z "$(uci -q changes firewall)$(uci -q changes dhcp)" ] || return 1
  lane_readback || return 1
  tls_ip=$(uci -q get firewall.vpn_panel_transparent_https.dest_ip) || return 1
  tls_port=$(uci -q get firewall.vpn_panel_transparent_https.dest_port) || return 1
  case "$tls_ip:$tls_port" in 10.77.0.12:443|10.77.0.40:2443) ;; *) return 1 ;; esac
  if [ "$kind" = smart-edge ]; then
    pool_hash=$(hash "$pool") || return 1
    [ "$pool_hash" != absent ] || return 1
    . "$pool"
    smart_dns_pool_check || return 1
    nft list table inet fw4 | grep -F "$tls_ip:$tls_port" >/dev/null || return 1
  fi
  printf '%s %s %s %s %s %s %s %s %s %s %s\n' \
    "$(hash "$controller")" "$(hash "$init")" "$(hash "$binary")" "$(hash "$helper")" \
    "$(hash "$pool")" "$(hash "$public_ingress")" "$(hash /etc/config/firewall)" "$(hash /etc/config/dhcp)" \
    "$(text_hash "$routes")" "$(text_hash "$rules")" "$tls_ip:$tls_port"
}
source_admission || { echo 'Router planner source admission failed' >&2; exit 1; }
validate_state_paths || { echo 'Controller state path is nonregular; update refused' >&2; exit 1; }
for path in "$controller" "$init"; do
  artifact_hash=$(hash "$path") || exit 1
  [ "$artifact_hash" != absent ] && [ -x "$path" ] || exit 1
done
/etc/rc.common "$init" enabled >/dev/null 2>&1 || { echo 'Existing controller is not enabled; update refused' >&2; exit 1; }
running || { echo 'Existing controller identity is not running; update refused' >&2; exit 1; }
if [ "$operation" = inspect ]; then manifest; exit; fi
[ "$operation" = apply ] || exit 2
stage=$1 new_script=$2 new_init=$3 policy_revision=${5:-}
# OpenSSH joins command arguments for the remote shell. Keep this multi-field
# snapshot in one token; an empty Telegram policy argument may be omitted.
expected=$(printf '%s' "$4" | tr ',' ' ')
[ "$(hash "$stage/controller.sh")" = "$new_script" ] && [ "$(hash "$stage/controller.init")" = "$new_init" ] || exit 1
sh -n "$stage/controller.sh"
sh -n "$stage/controller.init"
# BusyBox flock has no -w option. Keep the same bounded wait on the
# already-open descriptor; never replace the lock inode or drop ownership.
lock_wait() {
  lock_wait_seconds=$1 lock_wait_fd=$2
  while ! flock -n "$lock_wait_fd"; do
    [ "$lock_wait_seconds" -gt 0 ] || return 1
    lock_wait_seconds=$((lock_wait_seconds - 1))
    sleep 1
  done
}
exec 8>/var/lock/vpn-panel-autoheal-engine.lock
lock_wait 15 8
source_admission || exit 1
validate_state_paths || exit 1
[ "$(manifest)" = "$expected" ] || { echo 'Controller or routing changed during staging; update refused' >&2; exit 1; }
read -r old_script old_init old_binary old_helper old_pool old_public old_firewall old_dhcp old_routes old_rules old_tls <<EOF
$expected
EOF
. "$helper"
BEZ_PLAN_BIN="$binary"
now_ms="$(date +%s)000"
if [ "$kind" = telegram ]; then
  request=$(printf '{"family":"local_repair","schema_version":1,"now_ms":%s,"context":"controller-admission:v1","target":"router_telegram_lane","desired_enabled":true,"prerequisite":{"ok":true,"checked_at_ms":%s},"local":{"ok":true,"checked_at_ms":%s},"upstream":null,"state":null}' "$now_ms" "$now_ms" "$now_ms")
  bez_plan_call local_repair "$request" "$stage/admission.json"
else
  request=$(printf '{"family":"dual_edge","schema_version":1,"now_ms":%s,"context":"controller-admission:v1","current":"primary","primary":{"local":{"ok":true,"checked_at_ms":%s},"egress":{"ok":true,"checked_at_ms":%s}},"backup":{"local":{"ok":true,"checked_at_ms":%s},"egress":{"ok":true,"checked_at_ms":%s}},"configuration":{"ok":true,"checked_at_ms":%s},"state":null}' "$now_ms" "$now_ms" "$now_ms" "$now_ms" "$now_ms" "$now_ms")
  bez_plan_call dual_edge "$request" "$stage/admission.json"
fi
[ "$BEZ_PLAN_ACTION" = hold ] || { echo 'Controller planner admission did not hold' >&2; exit 1; }
backup=/root/vpn-panel-controller-updates/$(basename "$stage")
umask 077
mkdir -p /root/vpn-panel-controller-updates
bez_plan_sync /root
mkdir "$backup"
bez_plan_sync /root/vpn-panel-controller-updates
cp -p "$controller" "$backup/controller"
cp -p "$init" "$backup/init"
cp -p /etc/config/firewall "$backup/firewall"
cp -p /etc/config/dhcp "$backup/dhcp"
printf '%s\n' "$expected" >"$backup/before.manifest"
ip -4 route show table 100 >"$backup/table100.before"
ip -4 rule show >"$backup/rules.before"
printf 'source_revision=%s\ncontroller=%s\nscript_sha256=%s\ninit_sha256=%s\npolicy_revision=%s\n' "$revision" "$name" "$new_script" "$new_init" "$policy_revision" >"$backup/release"
printf 'before_controller_sha256=%s\nbefore_init_sha256=%s\nplanner_sha256=%s\nhelper_sha256=%s\ndns_pool_sha256=%s\npublic_ingress_script_sha256=%s\nfirewall_sha256=%s\ndhcp_sha256=%s\ntable100_sha256=%s\nrules_sha256=%s\ncurrent_tls=%s\n' \
  "$old_script" "$old_init" "$old_binary" "$old_helper" "$old_pool" "$old_public" "$old_firewall" "$old_dhcp" "$old_routes" "$old_rules" "$old_tls" >>"$backup/release"
printf 'prepared\n' >"$backup/outcome"
for file in controller init firewall dhcp before.manifest table100.before rules.before release outcome; do bez_plan_sync "$backup/$file"; done
bez_plan_sync "$backup"
[ "$(hash "$backup/controller")" = "$old_script" ] && [ "$(hash "$backup/init")" = "$old_init" ] || exit 1
[ "$(manifest)" = "$expected" ] || { echo 'Controller or routing changed while taking backups' >&2; exit 1; }
init_installed=0
stopped=0
controller_installed=0
runtime_locked=0
atomic_copy() {
  source=$1 destination=$2 preserve_mode=${3:-0}
  temporary=$(mktemp "$destination.update.XXXXXX") || return 1
  if ! cp -p "$source" "$temporary" || { [ "$preserve_mode" = 0 ] && ! chmod 0755 "$temporary"; } || ! bez_plan_sync "$temporary" || ! mv -fT "$temporary" "$destination"; then
    rm -f "$temporary"; return 1
  fi
  bez_plan_sync "${destination%/*}"
}
owned_artifacts() {
  current_controller=$(hash "$controller") || return 1
  { [ "$current_controller" = "$old_script" ] || [ "$current_controller" = "$new_script" ]; } &&
    [ "$(hash "$init")" = "$new_init" ] &&
    [ "$(hash "$binary")" = "$old_binary" ] && [ "$(hash "$helper")" = "$old_helper" ]
}
rollback() {
  rc=$?
  trap - EXIT HUP INT TERM
  if [ "$rc" -ne 0 ]; then
    outcome=stopped-for-review
    if [ "$init_installed" = 1 ] && owned_artifacts; then
      restored=1
      if [ "$stopped" = 1 ]; then
        ubus call service delete "{\"name\":\"$name\"}" >/dev/null 2>&1 || :
        [ "$controller_installed" = 0 ] || atomic_copy "$backup/controller" "$controller" 1 || restored=0
        if [ "$runtime_locked" = 1 ]; then flock -u 9 || :; runtime_locked=0; fi
        # Use the reviewed route-preserving start hook with the old script.
        # Never invoke an unknown old init stop/start hook during rollback.
        if [ "$restored" = 1 ] && [ "$(hash "$controller")" = "$old_script" ]; then
          /etc/rc.common "$init" start >/dev/null 2>&1 && wait_running || restored=0
        else
          restored=0
        fi
      fi
      if [ "$restored" = 1 ] && [ "$(hash "$init")" = "$new_init" ]; then
        atomic_copy "$backup/init" "$init" 1 || restored=0
      else
        restored=0
      fi
      [ "$restored" = 0 ] || outcome=rolled-back-owned-artifacts
    elif [ "$stopped" = 0 ] && [ "$(hash "$init")" = "$old_init" ] && [ "$(hash "$controller")" = "$old_script" ]; then
      outcome=unchanged
    elif [ "$init_installed" = 1 ]; then
      echo 'Preserving newer controller/planner owner; manual review required' >&2
    fi
    printf '%s\n' "$outcome" >"$backup/outcome"
    if [ "$(hash "$binary")" = "$old_binary" ] && [ "$(hash "$helper")" = "$old_helper" ]; then bez_plan_sync "$backup/outcome" || :; fi
    printf 'Controller update failed; receipt=%s outcome=%s\n' "$backup" "$outcome" >&2
  fi
  exit "$rc"
}
trap rollback EXIT
trap 'exit 1' HUP INT TERM
# Install the known no-route init before stopping procd. Old stop_service may
# roll back steering; ubus deletes only this managed process without that hook.
init_installed=1
atomic_copy "$stage/controller.init" "$init"
stopped=1
ubus call service delete "{\"name\":\"$name\"}" >/dev/null
mkdir -p "$state_dir"
exec 9>"$state_dir/lock"
lock_wait 10 9
runtime_locked=1
[ "$(hash "$controller")" = "$old_script" ] && [ "$(hash "$init")" = "$new_init" ] || exit 1
for file in planner.json state status; do
  state_hash=$(hash "$state_dir/$file") || exit 1
  [ "$state_hash" != absent ] || continue
  cp -p "$state_dir/$file" "$backup/state-$file.before"
  bez_plan_sync "$backup/state-$file.before"
done
controller_installed=1
atomic_copy "$stage/controller.sh" "$controller"
desired="$new_script $new_init $old_binary $old_helper $old_pool $old_public $old_firewall $old_dhcp $old_routes $old_rules $old_tls"
[ "$(manifest)" = "$desired" ] || { echo 'Routing changed before controller activation' >&2; exit 1; }
flock -u 9
runtime_locked=0
/etc/rc.common "$init" start
wait_running
/etc/rc.common "$init" enabled >/dev/null 2>&1
[ "$(manifest)" = "$desired" ] || { echo 'Controller activation changed preserved routing or artifacts' >&2; exit 1; }
source_admission
printf '%s\n' "$desired" >"$backup/after.manifest"
ip -4 route show table 100 >"$backup/table100.after"
ip -4 rule show >"$backup/rules.after"
ubus call service list "{\"name\":\"$name\"}" >"$backup/service.after.json"
printf 'committed\n' >"$backup/outcome"
for file in after.manifest table100.after rules.after service.after.json outcome; do bez_plan_sync "$backup/$file"; done
bez_plan_sync "$backup"
trap - EXIT HUP INT TERM
printf 'Controller updated: %s revision=%s receipt=%s; HAOS table100, TLS, DNS and public ingress preserved\n' "$name" "$revision" "$backup"
REMOTE

expected="$(ssh "${ssh_opts[@]}" "$router" sh -s -- inspect "$kind" "$revision" "$helper_sha" <"$local_stage/transaction.sh")"
python3 - "$expected" <<'PY'
import re,sys
fields=sys.argv[1].split()
assert len(fields)==11 and all(value=='absent' or re.fullmatch('[0-9a-f]{64}',value) for value in fields[:10]), 'invalid router snapshot'
assert fields[-1] in ('10.77.0.12:443','10.77.0.40:2443'), 'unknown TLS owner'
PY
remote_stage="/tmp/vpn-panel-controller-${kind}-${revision:0:12}-$(date -u +%Y%m%dT%H%M%SZ)-$$"
ssh "${ssh_opts[@]}" "$router" "umask 077; mkdir '$remote_stage'"
cp "$source_script" "$local_stage/controller.sh"
cp "$source_init" "$local_stage/controller.init"
scp -O "${ssh_opts[@]}" "$local_stage/controller.sh" "$local_stage/controller.init" "$router:$remote_stage/"
verify_policy_consumers
expected_wire=${expected// /,}
ssh "${ssh_opts[@]}" "$router" sh -s -- apply "$kind" "$revision" "$helper_sha" "$remote_stage" "$script_sha" "$init_sha" "$expected_wire" "$policy_revision" <"$local_stage/transaction.sh"
verify_policy_consumers
