#!/bin/bash
# The published 1.5.2, as people have it, with a second engine beside Xray in
# the client and in the administrator's part, becomes this version by itself.
# Protects: nobody stays on 1.5 for ever, the connection, the full VPN and the
# reserve go on, and the second engine goes from the computer.
# REMOVE_AFTER(2027-06-30): nobody updates from 1.5 any more.
# Usage (root, on a disposable computer):
#   xray=PATH test-linux-update-from-1.5.sh BUILD_DIR USER    (BUILD_DIR of build-test-update.sh)
set -euo pipefail
export LC_ALL=C.UTF-8
build=$(realpath "$1") user=$2 uid=$(id -u "$2")
. "$(dirname "$0")/fixtures/linux-computer.sh"
platform=$(< "$build/platform")
. "$(dirname "$0")/fixtures/linux-releases.sh"
state=$home/.local/share/bezvpn programs=/usr/local/lib/bezvpn allow=/etc/sudoers.d/password-is-entered

say "1.5.2 is installed, with a reserve and the full VPN"
the_world
the_home_lies
boot
person mkdir /tmp/package
person tar --extract --directory /tmp/package < <(tar --create --directory "$build/1.5" .)
person /tmp/package/client/bezvpn setup "vless://$id@server.example:4430?type=tcp&security=none&encryption=none#Home" || fail "setup"
person bezvpn profile all > /dev/null || fail "all sites through the VPN"
person systemctl --user stop bezvpn-update.timer 2>/dev/null || true
# Another program of this computer that finds a way of its own.
cat > "$work/other.json" <<JSON
{"inbounds":[{"listen":"127.0.0.1","port":1080,"protocol":"socks"}],"outbounds":[{"protocol":"vless","settings":{"address":"server.example","port":4430,"id":"$id","encryption":"none"}}]}
JSON
ip netns exec bvhome "$xray" run -c "$work/other.json" > "$work/other.log" 2>&1 &
other=$!
within 10 at_home curl --silent --max-time 4 --proxy socks5h://127.0.0.1:1080 http://blocked.example/ || fail "the other program does not work"
bezvpn source reserve socks5://127.0.0.1:1080 "Other" || fail "the reserve is not added"
bezvpn connection local --unverified || fail "the client does not connect"
within 5 works || fail "the proxy does not work"
inside test -x "$state/bin/sing-box" || fail "this is not 1.5"
inside sh -c "echo '$user ALL=(root) NOPASSWD: ALL' > $allow"
bezvpn vpn setup || fail "vpn setup"
inside rm "$allow"
inside test -x "$programs/sing-box" || fail "this is not the administrator's part of 1.5"
bezvpn connection vpn --unverified || fail "the full VPN does not come up"
opens blocked.example site || fail "the blocked site does not open in the full VPN"

say "It becomes this version, without a password"
publish release 0.9.2 "$(commit 2)" "$build/new"
person systemctl --user start bezvpn-update.service || fail "the update does not start"
within 40 page_version "$(commit 2)" || fail "the new version did not come: $(bezvpn auto-update status)"
[[ $(installed) == 0.9.2 ]] || fail "the programs are not the new ones"
within 15 opens blocked.example site || fail "the full VPN is lost after the update"
bezvpn upgrade || fail "the next look for an update fails"
within 15 opens blocked.example site || fail "the full VPN is lost with the new administrator's part"

say "One engine is left"
[[ $(inside ls "$programs" | sort | xargs) == "protocol tunnel xray" ]] || fail "the administrator's part: $(inside ls "$programs")"
inside test ! -e "$state/bin/sing-box" || fail "the second engine is left: $(inside ls "$state/bin")"
[[ -z $(ip netns pids bvhome | xargs -r ps -o comm= -p | grep sing-box) ]] || fail "the second engine still runs"

say "The reserve goes on"
bezvpn connection local --unverified || fail "the client does not come back from the full VPN"
within 10 works || fail "the proxy does not work after the update"
bezvpn endpoint reserve-socks-1080 || fail "the reserve cannot be chosen"
within 10 works || fail "the reserve does not work"
kill "$other"
within 10 eval '! works' || fail "the reserve was not what opened the site"
bezvpn off > /dev/null || fail "off"
say "Everything passed"
