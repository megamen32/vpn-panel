#!/bin/sh
set -eu
case "${0##*/}" in
ssh)
    [ "$5" = "--" ] && [ "$6" = fake.invalid ] || exit 90
    # Run the actual remote transaction with every router path rooted here.
    script=$(printf '%s' "$7" | sed "s|/etc/|./etc/|g;s|/tmp/|./tmp/|g;s|/usr/lib/|./lib/|g;s|/usr/sbin/|./bin/|g")
    if [ -f race ] && echo "$script" | grep -q '^expected='; then
        rm race
        touch etc/vpn-panel-smart-edge-failover/enabled
    fi
    exec sh -c "$script";;
uci)
    if [ "$1" = -q ]; then shift; fi
    key=${2%%=*}
    db=etc/config/${key%%.*}
    case "$1" in
        show) cat "$db";;
        get) awk -v k="$key" 'index($0,k"=")==1 {print substr($0,length(k)+2);found=1} END{exit !found}' "$db";;
        changes) :;;
        commit|revert) echo "$*" >>events;;
        set|add_list|del_list|delete)
            old=$(uci get "$key" || :)
            awk -v k="$key" 'index($0,k"=")!=1' "$db" >tmp/db
            mv tmp/db "$db"
            case "$1" in
                set) echo "$2" | sed "s|confdir=./etc/|confdir=/etc/|" >>"$db";;
                del_list) echo "$key=${old% *}" >>"$db";;
                add_list) echo "$key=${old:+$old }${2#*=}" >>"$db";;
            esac;;
        *) exit 91;;
    esac;;
*)
    echo "${0##*/} $1" >> events
    if [ -f "fail-$1" ]; then rm "fail-$1"; exit 42; fi;;
esac
