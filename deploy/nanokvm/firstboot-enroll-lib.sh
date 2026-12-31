# POSIX / BusyBox shell helpers. The production entrypoint fixes every path,
# owner and expected artifact hash; test fixtures call enroll_main explicitly.
# This code must not be used to upgrade an already configured gateway.
exists() { [ -e "$1" ] || [ -L "$1" ]; }
refuse() { printf '%s\n' "Enrollment refused: $1" >&2; exit 1; }

protected_dir() {
    [ ! -L "$1" ] && [ -d "$1" ] || return 1
    [ "$(stat -c '%u:%a' "$1")" = "$uid:700" ]
}

parent_dir() {
    [ ! -L "$1" ] && [ -d "$1" ] || return 1
    case "$(stat -c '%u:%a' "$1")" in "$uid:700"|"$uid:755") return 0;; esac
    return 1
}

private_file() {
    [ ! -L "$1" ] && [ -f "$1" ] || return 1
    [ "$(stat -c '%u:%a:%h' "$1")" = "$uid:600:1" ]
}

binary_file() {
    [ ! -L "$1" ] && [ -f "$1" ] && [ -x "$1" ] || return 1
    case "$(stat -c '%u:%a:%h' "$1")" in
        "$uid:700:1"|"$uid:755:1") ;;
        *) return 1;;
    esac
    hash=$(sha256sum "$1") || return 1
    [ "${hash%% *}" = "$2" ]
}

# Input is never printed. Restrict size and require exactly one newline.
read_line() {
    private_file "$1" || return 1
    bytes=$(wc -c < "$1") || return 1
    [ "$bytes" -le 4096 ] && [ "$bytes" -gt 1 ] || return 1
    [ "$(wc -l < "$1")" -eq 1 ] || return 1
    IFS= read -r value < "$1" || return 1
    [ "$bytes" -eq "$((${#value} + 1))" ]
}

valid_id() {
    case "$value" in
        *[!0-9a-f-]*|'') return 1;;
        ????????-????-????-????-????????????) ;;
        *) return 1;;
    esac
    printf '%s\n' "$value" | grep -Eq '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
}

write_id() {
    (set -C; umask 077; printf '%s\n' "$device_id" > "$1") || return 1
    private_file "$1"
}

clean_home() {
    for old in "$home" "$home.new" "$home.last" "$home.before" "$service"; do
        if exists "$old"; then return 1; fi
    done
    return 0
}

confirmed_home() {
    protected_dir "$home" && private_file "$home/settings.json" &&
        private_file "$home/config.json" && private_file "$home/stored.json" &&
        [ ! -L "$home/service" ] && [ -f "$home/service" ] &&
        [ "$(stat -c '%u:%a:%h' "$home/service")" = "$uid:700:1" ] &&
        [ -L "$service" ] && [ "$(readlink "$service")" = "$home/service" ]
}

enroll_main() (
    set +x
    set -eu
    umask 077
    export LC_ALL=C
    [ "$#" -eq 9 ] || refuse arguments
    op=$1 state=$2 home=$3 service=$4 package=$5 uid=$6 uuid=$7
    gateway_sha=$8 xray_sha=$9
    case "$op" in init|enroll) ;; *) refuse operation;; esac
    # Fixed production parents (test parents are isolated fixtures).
    for parent in "$(dirname "$state")" "$(dirname "$home")" "$(dirname "$service")" "$(dirname "$package")"; do
        parent_dir "$parent" || refuse "untrusted parent directory"
    done
    if ! exists "$state"; then
        [ "$op" = init ] && clean_home || refuse "not a clean first boot"
        mkdir -m 700 "$state" || refuse "state directory unavailable"
    fi
    protected_dir "$state" || refuse "untrusted state directory"
    mkdir -m 700 "$state/.lock" 2>/dev/null || refuse "enrollment lock exists; inspect locally"
    trap 'rmdir "$state/.lock" 2>/dev/null || :' 0
    trap 'exit 1' HUP INT TERM
    if ! exists "$state/device-id"; then
        [ "$op" = init ] && clean_home || refuse "device identity missing"
        for previous in "$state/pending-id" "$state/subscription" "$state/attempted-id" "$state/installed-id"; do
            if exists "$previous"; then refuse "unbound prior enrollment state"; fi
        done
        IFS= read -r value < "$uuid" || refuse "device identity unavailable"
        valid_id || refuse "device identity malformed"
        device_id=$value
        write_id "$state/device-id" || refuse "identity creation failed"
    fi
    read_line "$state/device-id" && valid_id || refuse "device identity invalid"
    device_id=$value
    if [ "$op" = init ]; then
        printf '%s\n' "$device_id"
        exit 0
    fi

    if exists "$state/installed-id"; then
        read_line "$state/installed-id" && [ "$value" = "$device_id" ] &&
            confirmed_home || refuse "installed identity or home changed"
        for previous in "$state/pending-id" "$state/subscription" "$state/attempted-id"; do
            if exists "$previous"; then refuse "incomplete previous enrollment; inspect locally"; fi
        done
        printf '%s\n' "Already enrolled"
        exit 0
    fi
    if exists "$state/attempted-id"; then refuse "prior attempt unresolved; inspect locally"; fi
    clean_home || refuse "existing or copied gateway state"
    parent_dir "$package" || refuse "untrusted package directory"
    binary_file "$package/bez-gateway" "$gateway_sha" &&
        binary_file "$package/xray" "$xray_sha" || refuse "package verification failed"
    read_line "$state/pending-id" && [ "$value" = "$device_id" ] ||
        refuse "subscription is not bound to this device identity"
    read_line "$state/subscription" || refuse "protected subscription input required"
    case "$value" in
        https://vpn.bezrabotnyi.com/sub/*) token=${value#https://vpn.bezrabotnyi.com/sub/};;
        *) refuse "subscription issuer not accepted";;
    esac
    case "$token" in *[!A-Za-z0-9._~-]*|'') refuse "subscription format not accepted";; esac
    [ "${#token}" -le 512 ] || refuse "subscription format not accepted"
    unset value token
    write_id "$state/attempted-id" || refuse "attempt was not recorded"
    # No secret argv/env, no inherited BEZ_HOME or BEZ_LAN, no installer
    # output. Gateway daemon logs are a separate contract (see README).
    if ! env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C \
        "$package/bez-gateway" install < "$state/subscription" >/dev/null 2>&1; then
        refuse "installer failed; input retained and retry blocked"
    fi
    confirmed_home || refuse "installer outcome unconfirmed; retry blocked"
    write_id "$state/installed-id" || refuse "completion not recorded"
    rm -- "$state/subscription" "$state/pending-id" "$state/attempted-id" ||
        refuse "completion cleanup failed; inspect locally"
    printf '%s\n' "Enrollment completed"
)
