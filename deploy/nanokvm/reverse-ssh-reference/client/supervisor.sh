#!/bin/sh
# Functions only. The installed root-owned worker supplies the fixed paths.
# No config is executed as shell code; never print credential material.
valid_port() {
    case $1 in ''|0*|*[!0-9]*) return 1;; esac
    [ ${#1} -le 5 ] && [ "$1" -le 65535 ]
}
read_config() {
    SERVER_HOST= SERVER_PORT= SERVER_USER= REMOTE_PORT=
    seen=' '
    while IFS= read -r line || [ -n "$line" ]; do
        case $line in ''|'#'*) continue;; *=*) ;; *) return 1;; esac
        name=${line%%=*}; value=${line#*=}
        case "$seen" in *" $name "*) return 1;; esac
        case $name in
            SERVER_HOST)
                case $value in ''|CHANGE_ME*|-*|.*|*[!A-Za-z0-9.-]*) return 1;; esac
                SERVER_HOST=$value;;
            SERVER_PORT) valid_port "$value" || return 1; SERVER_PORT=$value;;
            SERVER_USER)
                case $value in ''|CHANGE_ME*|-*|*[!A-Za-z0-9_-]*) return 1;; esac
                SERVER_USER=$value;;
            REMOTE_PORT) valid_port "$value" && [ "$value" -ge 1024 ] || return 1; REMOTE_PORT=$value;;
            *) return 1;;
        esac
        seen="$seen$name "
    done < "$1"
    [ -n "$SERVER_HOST" ] && [ -n "$SERVER_PORT" ] && [ -n "$SERVER_USER" ] && [ -n "$REMOTE_PORT" ]
}
run_ssh() {
    # No shell/session, remote listen only on server loopback, local SSH only.
    # Ignore ambient ssh_config and agent; exact pinned host key required.
    exec "$1" -F /dev/null -N -T -o BatchMode=yes -o IdentitiesOnly=yes \
        -o IdentityAgent=none -o PreferredAuthentications=publickey -o PasswordAuthentication=no \
        -o KbdInteractiveAuthentication=no -o StrictHostKeyChecking=yes \
        -o "UserKnownHostsFile=$2/known_hosts" -o GlobalKnownHostsFile=/dev/null \
        -o UpdateHostKeys=no -o ConnectTimeout=10 -o ServerAliveInterval=20 \
        -o ServerAliveCountMax=3 -o ExitOnForwardFailure=yes -o ForwardAgent=no \
        -o ForwardX11=no -o PermitLocalCommand=no -o ControlMaster=no \
        -o ControlPath=none -o ProxyCommand=none -o ProxyJump=none \
        -i "$2/device_key" -p "$SERVER_PORT" \
        -R "127.0.0.1:$REMOTE_PORT:127.0.0.1:22" -- "$SERVER_USER@$SERVER_HOST"
}
monotonic_seconds() {
    IFS=' ' read -r up rest < /proc/uptime || return 1
    up=${up%%.*}; case $up in ''|*[!0-9]*) return 1;; esac
    printf '%s\n' "$up"
}
stop_child() {
    stopping=1
    [ -z "$child" ] || kill -TERM "$child" 2>/dev/null || :
}
supervise() {
    stopping=0 child= backoff=2
    trap 'stop_child' TERM INT HUP
    while [ "$stopping" -eq 0 ]; do
        before=$(monotonic_seconds) || before=
        run_ssh "$1" "$2" >/dev/null 2>&1 & child=$!
        [ "$stopping" -eq 0 ] || kill -TERM "$child" 2>/dev/null || :
        wait "$child" || :
        if [ "$stopping" -ne 0 ]; then wait "$child" 2>/dev/null || :; break; fi
        child=
        after=$(monotonic_seconds) || after=
        if [ -n "$before" ] && [ -n "$after" ] && [ "$after" -ge "$before" ] && [ "$((after-before))" -ge 60 ]; then backoff=2; fi
        sleep "$backoff" & child=$!
        [ "$stopping" -eq 0 ] || kill -TERM "$child" 2>/dev/null || :
        wait "$child" || :
        if [ "$stopping" -ne 0 ]; then wait "$child" 2>/dev/null || :; break; fi
        child=
        backoff=$((backoff * 2)); [ "$backoff" -le 60 ] || backoff=60
    done
    trap - TERM INT HUP
    return 0
}
