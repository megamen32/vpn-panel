#!/bin/sh
# Installed Linux native stage entrypoint. No checkout or Node required.
set -eu
usage() {
    printf '%s\n' 'usage: start LOOPBACK_PORT PUBLIC_BASE_URL PG_ENV_NAME DELIVERY_MANIFEST' \
        '   or: start LOOPBACK_PORT PUBLIC_BASE_URL --flag value ...' >&2
    exit 64
}
case "$0" in
    /*) ;;
    *) printf '%s\n' 'start requires an absolute installed path' >&2; exit 64 ;;
esac
bundle=$(CDPATH= cd -P -- "${0%/*}" && pwd -P)

case "${1:-}" in
    --production-readiness)
        [ "$#" -eq 2 ] || usage
        exec "$bundle/bin/bez-panel-server" --verify-production-readiness "$2"
        ;;
    --production)
        [ "$#" -ge 2 ] || usage
        # Explicit production mode is refused until qualified owner, runtime
        # route receipts and artifact identity are implemented. Never fall
        # through to the fixture/candidate boot path.
        exec "$bundle/bin/bez-panel-server" --verify-production-readiness "$2"
        ;;
esac
[ "$#" -ge 3 ] || usage
port=$1
origin=$2
shift 2
case "$1" in
    --*) ;; # Explicit options, validated in order by this installed Rust binary.
    *)
        [ "$#" -eq 2 ] || usage
        set -- --admin-users-pg-env "$1" --smart-dns-delivery-manifest "$2"
        ;;
esac
exec "$bundle/bin/bez-panel-server" "$bundle/assets" "$port" "$origin" "$@"
