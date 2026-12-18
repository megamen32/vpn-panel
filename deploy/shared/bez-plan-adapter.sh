#!/bin/sh
# Shared I/O boundary only. The local Rust executable owns every decision.
# Callers provide facts, an opaque state path and a narrow effect allowlist.

BEZ_PLAN_BIN=${BEZ_PLAN_BIN:-/usr/bin/bez-plan}
BEZ_PLAN_TIMEOUT=${BEZ_PLAN_TIMEOUT:-3}

bez_plan_json() {
    # Only fixed top-level field names are accepted; never evaluate input code.
    case "$1" in schema_version|family|action|target|reason|state) ;; *) return 2 ;; esac
    if command -v jq >/dev/null 2>&1; then
        if [ "$1" = state ]; then jq -ce '.state | select(type == "object")';
        else jq -er ".${1} | select(. != null)"; fi
    else
        "${BEZ_JSON_FILTER_BIN:-jsonfilter}" -e "@.$1"
    fi
}

bez_plan_state_path() {
    # Never follow a symlink or treat a directory as a state reservation.
    if [ -L "$1" ] || { [ -e "$1" ] && [ ! -f "$1" ]; }; then
        printf 'planner state path is not a regular file\n' >&2
        return 1
    fi
}

bez_plan_state() {
    bez_plan_state_path "$1" || return 1
    if [ -e "$1" ]; then
        [ -s "$1" ] || { printf 'planner state is empty\n' >&2; return 1; }
        cat "$1" || return 1
    else
        printf 'null'
    fi
}

bez_plan_bounded() (
    # Controllers hold their transaction flock on fd 9. This subshell and
    # its planner/timer children need only explicit I/O; no timer descendant
    # may keep the lock alive after the controller has exited.
    exec 9>&-
    case "$BEZ_PLAN_TIMEOUT" in ''|*[!0-9]*) exit 2 ;; esac
    [ "$BEZ_PLAN_TIMEOUT" -ge 1 ] && [ "$BEZ_PLAN_TIMEOUT" -le 10 ] || exit 2
    _bez_pid=; _bez_timer=
    _bez_cleanup() {
        if [ -n "$_bez_timer" ]; then kill "$_bez_timer" 2>/dev/null || :; wait "$_bez_timer" 2>/dev/null || :; fi
        if [ -n "$_bez_pid" ]; then kill -KILL "$_bez_pid" 2>/dev/null || :; wait "$_bez_pid" 2>/dev/null || :; fi
    }
    trap _bez_cleanup EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM HUP
    # POSIX shells may replace stdin with /dev/null before an async command's
    # redirects. Preserve it in this subshell before forking the owned child.
    exec 7<&0
    "$@" <&7 7<&- &
    _bez_pid=$!
    exec 7<&-
    # OpenWrt lacks timeout. Bound only this child; never signal by process name.
    (
        trap - EXIT
        _bez_sleep=
        trap '[ -z "$_bez_sleep" ] || { kill "$_bez_sleep" 2>/dev/null || :; wait "$_bez_sleep" 2>/dev/null || :; }; exit 0' TERM INT HUP
        sleep "$BEZ_PLAN_TIMEOUT" & _bez_sleep=$!
        wait "$_bez_sleep" || exit 0
        _bez_sleep=
        kill "$_bez_pid" 2>/dev/null || :
        sleep 1 & _bez_sleep=$!
        wait "$_bez_sleep" || exit 0
        _bez_sleep=
        kill -KILL "$_bez_pid" 2>/dev/null || :
    ) &
    _bez_timer=$!
    _bez_rc=0
    wait "$_bez_pid" || _bez_rc=$?
    _bez_pid=
    kill "$_bez_timer" 2>/dev/null || :
    wait "$_bez_timer" 2>/dev/null || :
    _bez_timer=
    exit "$_bez_rc"
)

bez_plan_run() (
    umask 077
    [ -x "$BEZ_PLAN_BIN" ] || { printf 'shared planner unavailable\n' >&2; exit 1; }
    _bez_dir=$(mktemp -d "${TMPDIR:-/tmp}/bez-plan.XXXXXX") || exit 1
    trap 'rm -f "$_bez_dir/request" "$_bez_dir/response" "$_bez_dir/error"; rmdir "$_bez_dir"' EXIT
    printf '%s\n' "$1" >"$_bez_dir/request" || exit 1
    _bez_rc=0
    bez_plan_bounded "$BEZ_PLAN_BIN" infrastructure-plan --json \
        <"$_bez_dir/request" >"$_bez_dir/response" 2>"$_bez_dir/error" || _bez_rc=$?
    [ "$_bez_rc" = 0 ] || { printf 'shared planner failed (exit=%s)\n' "$_bez_rc" >&2; exit 1; }
    [ "$(wc -c <"$_bez_dir/response")" -le 262144 ] || { printf 'planner response exceeds bound\n' >&2; exit 1; }
    cat "$_bez_dir/response"
)

bez_plan_sync() {
    # OpenWrt sync may only support a global disk flush. The shared executable
    # supplies the exact file/directory operation with no-follow admission.
    _bez_sync_result=$(bez_plan_bounded "$BEZ_PLAN_BIN" sync-path -- "$1") || return 1
    [ "$_bez_sync_result" = bez.durable-path-sync.v1 ] || {
        printf 'shared durable sync capability unavailable; effect withheld\n' >&2
        return 1
    }
}

bez_plan_call() {
    _bez_family=$1; _bez_request=$2; _bez_state_path=$3
    BEZ_PLAN_RESPONSE=; BEZ_PLAN_ACTION=; BEZ_PLAN_TARGET=; BEZ_PLAN_REASON=
    bez_plan_state_path "$_bez_state_path" || return 1
    BEZ_PLAN_RESPONSE=$(bez_plan_run "$_bez_request") || return 1
    [ "$(printf '%s' "$BEZ_PLAN_RESPONSE" | bez_plan_json schema_version)" = 1 ] || return 1
    [ "$(printf '%s' "$BEZ_PLAN_RESPONSE" | bez_plan_json family)" = "$_bez_family" ] || return 1
    BEZ_PLAN_ACTION=$(printf '%s' "$BEZ_PLAN_RESPONSE" | bez_plan_json action) || return 1
    BEZ_PLAN_TARGET=$(printf '%s' "$BEZ_PLAN_RESPONSE" | bez_plan_json target) || BEZ_PLAN_TARGET=
    BEZ_PLAN_REASON=$(printf '%s' "$BEZ_PLAN_RESPONSE" | bez_plan_json reason) || return 1
    case "$_bez_family:$BEZ_PLAN_ACTION" in
        regional:hold|regional:select|local_repair:hold|local_repair:repair|local_repair:restart|dual_edge:hold|dual_edge:switch|dual_edge:repair|dual_edge:reject) ;;
        *) printf 'unexpected shared planner action\n' >&2; return 1 ;;
    esac
    _bez_state=$(printf '%s' "$BEZ_PLAN_RESPONSE" | bez_plan_json state) || return 1
    case "$_bez_state" in \{*) ;; *) printf 'invalid opaque planner state\n' >&2; return 1 ;; esac
    case "$_bez_state_path" in */*) _bez_parent=${_bez_state_path%/*} ;; *) _bez_parent=. ;; esac
    mkdir -p "$_bez_parent" || return 1
    _bez_temp=$(mktemp "$_bez_state_path.XXXXXX") || return 1
    # -T is supported by both target BusyBox and GNU mv: a concurrent directory
    # replacement must fail, never move the reservation inside that directory.
    if ! printf '%s\n' "$_bez_state" >"$_bez_temp" ||
       ! bez_plan_sync "$_bez_temp" ||
       ! bez_plan_state_path "$_bez_state_path" ||
       ! mv -fT "$_bez_temp" "$_bez_state_path"; then
        rm -f "$_bez_temp"
        printf 'planner state reservation failed; effect withheld\n' >&2
        return 1
    fi
    if ! bez_plan_sync "$_bez_parent"; then
        printf 'planner state directory sync failed; reservation retained, effect withheld\n' >&2
        return 1
    fi
}
