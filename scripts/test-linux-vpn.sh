#!/bin/bash
# The whole Linux client in full VPN mode, as a person uses it: installed from
# the archive by an ordinary user, allowed once by the administrator, under a
# real systemd that runs in a network of its own behind a lying home router.
# Protects: one password is enough, the mode survives a restart of the computer
# and of the engine, a forbidden country is never used, off and remove leave
# nothing.
# Usage (root, on a disposable computer): xray=PATH test-linux-vpn.sh ARCHIVE USER
set -euo pipefail
export LC_ALL=C.UTF-8
archive=$(realpath "$1") user=$2 uid=$(id -u "$2")
work=$(mktemp -d); chmod 711 "$work"
home=$(getent passwd "$user" | cut -d: -f6)
folders="etc usr/local var/lib var/log ${home#/}"
say() { printf '\n== %s\n' "$*"; }
fail() { echo "FAILED: $*" >&2; { tail -n 6 "$work"/*.log; inside tail -n 15 "$home/.local/share/bezvpn/runtime-jobs/bezvpn.log"; inside journalctl --boot -n 60 --output short-precise --no-pager; } >&2 || true; exit 1; }
. "$(dirname "$0")/fixtures/lying-home-network.sh"
booted=
inside() { nsenter --target "$booted" --mount --pid --net "$@"; }
person() { inside setpriv --reuid="$user" --regid="$user" --init-groups env -i HOME="$home" USER="$user" LANG=C.UTF-8 PATH="$home/.local/bin:/usr/bin:/bin" XDG_RUNTIME_DIR="/run/user/$uid" "$@"; }
halt() { if [[ $booted ]]; then kill -9 "$booted" 2>/dev/null || true; while [[ -e /proc/$booted ]]; do sleep 0.1; done; booted=; fi; }
cleanup() { code=$?; halt; gone bvhome; gone bvworld; umount "$work/etc" 2>/dev/null || true; rm -rf "$work"; exit "$code"; }
trap cleanup EXIT

# A computer that starts: systemd with folders of its own instead of the real
# ones, so nothing of it stays on this machine.
boot() {
  cat > "$work/boot" <<BOOT
set -e
mount --make-rprivate /
for folder in $folders; do
  mount -t overlay overlay -o "lowerdir=/\$folder,upperdir=$work/disk/\$folder/up,workdir=$work/disk/\$folder/work" "/\$folder"
done
grep -qF -- "$(sed -n 2p "$work/world.pem")" /etc/ssl/certs/ca-certificates.crt || cat "$work/world.pem" >> /etc/ssl/certs/ca-certificates.crt
# These places are emptied by a system that starts.
mount -t tmpfs tmpfs /tmp; mount -t tmpfs tmpfs /var/tmp; mount -t tmpfs tmpfs /run
# Only the services of the system itself, not those of this machine.
[[ -e /etc/bezvpn-test ]] || {
  rm -rf /etc/systemd/system/*.wants /etc/sudoers.d; mkdir -m 750 /etc/sudoers.d
  printf 'root ALL=(ALL:ALL) ALL\n%%sudo ALL=(ALL:ALL) ALL\n@includedir /etc/sudoers.d\n' > /etc/sudoers
  touch /etc/bezvpn-test
}
rm -f /etc/resolv.conf; echo 'nameserver 10.50.0.1' > /etc/resolv.conf; printf 'passwd: files\ngroup: files\nhosts: files dns\n' > /etc/nsswitch.conf
exec env -i container=lxc PATH=/usr/sbin:/usr/bin:/sbin:/bin /usr/lib/systemd/systemd --system --unit=multi-user.target
BOOT
  for folder in $folders; do mkdir -p "$work/disk/$folder/up" "$work/disk/$folder/work"; chown --reference="/$folder" "$work/disk/$folder/up"; chmod --reference="/$folder" "$work/disk/$folder/up"; done
  (
    for group in "" /systemd /unified; do
      group=/sys/fs/cgroup$group; [[ -e $group/cgroup.procs ]] || continue
      mkdir -p "$group/bezvpn-test"; echo "$BASHPID" > "$group/bezvpn-test/cgroup.procs"
    done
    exec nsenter --net=/run/netns/bvhome unshare --pid --mount --fork --kill-child --mount-proc bash "$work/boot"
  ) > "$work/boot.log" 2>&1 &
  starter=$!
  within 5 find_booted || fail "systemd does not start"
  within 10 inside systemctl start dbus.socket systemd-logind.service || fail "logind does not start"
  within 20 inside loginctl enable-linger "$user" || fail "the person cannot log in"
  within 20 person systemctl --user is-system-running --wait || fail "the services of the person do not start"
}
# The started shell became `unshare`, its child is the first process there.
find_booted() { booted=$(pgrep -P "$starter" -x systemd | head -1); [[ $booted ]]; }

say "A home with a router and a computer that starts"
the_world
within 5 opens blocked.example router || fail "the home network does not lie as it should"
boot

say "The client of an ordinary user"
person mkdir /tmp/package
person tar --extract --gzip --directory /tmp/package < "$archive"
link="vless://$id@server.example:4430?type=tcp&security=none&encryption=none#Home"
person sh -c "/tmp/package/*/setup '$link'" || fail "setup"
bezvpn() { person bezvpn "$@"; }
reason=$(bezvpn connection vpn 2>&1) && fail "the full VPN came up without the administrator"
[[ $reason == *"bezvpn vpn setup"* ]] || fail "the way to allow the full VPN is not named: $reason"

say "The password, once"
allow=/etc/sudoers.d/password-is-entered
inside sh -c "echo '$user ALL=(root) NOPASSWD: ALL' > $allow"
bezvpn vpn setup || fail "vpn setup"
inside rm "$allow"
if person sudo -n true 2>/dev/null; then fail "the client got more rights than it needs"; fi

say "The full VPN"
at_home ip rule > "$work/rules-before"
bezvpn connection vpn --unverified || fail "the full VPN does not come up"
opens blocked.example site || fail "the blocked site does not open"
state() { at_home curl --silent --max-time 5 http://127.0.0.1:28110/api/v1/state; }
says_vpn() { [[ $(state) == *'"connection":"vpn"'* ]]; }
says_vpn || fail "the page does not say that the VPN is on: $(state | head -c 300)"

# The other way of carrying packets is only for a firewall that refuses this one.
inside grep -q '"stack":"mixed"' /run/bezvpn/sing-box.json || fail "the tunnel took the slower way without a reason"

say "Never through a forbidden country"
api() { at_home curl --silent --max-time 10 "http://127.0.0.1:28110$1" "${@:2}"; }
field() { python3 -I -c 'import json, sys; print(json.load(sys.stdin)[sys.argv[1]])' "$1"; }
group='{"name":"Test","domains":["blocked.example"],"enabled":true,"country":"any","strategy":"leastping","egressGuard":{"denyCountries":["RU"],"unknown":"block"}}'
groups() { api /api/site-groups -H "X-Bez-CSRF: $(api /api/v1/session | field csrfToken)" -H 'Content-Type: application/json' --data "{\"revision\":\"$(api /api/site-groups | field revision)\",$1}"; }
saved=$(groups "\"action\":\"save\",\"group\":$group")
[[ $saved == *'"denyCountries":["RU"]'* ]] || fail "the ban is not saved: $saved"
proxied() { [[ $(at_home curl --silent --max-time 4 --proxy http://127.0.0.1:10809 "http://$1/") == "$2 "* ]]; }
closed_to_proxy() { ! proxied blocked.example site; }
within 20 opens blocked.example site || fail "an allowed country is closed: $(api /api/egress)"
echo RU > "$work/country"; bezvpn egress check > "$work/egress.log"
shut blocked.example && closed_to_proxy || fail "a site opens through a forbidden country: $(api /api/egress)"
opens direct.example direct || fail "the ban closed the other sites"
bezvpn connection local --unverified
closed_to_proxy && proxied direct.example direct || fail "the ban does not work without the full VPN"
echo FI > "$work/country"; bezvpn egress check > "$work/egress.log"
proxied blocked.example site || fail "the site stays closed after the exit changed: $(api /api/egress)"
bezvpn connection vpn --unverified; within 20 opens blocked.example site || fail "the site stays closed in the full VPN"

say "The computer restarts"
halt
# A real computer starts with empty network settings; this network outlives it.
at_home nft flush ruleset; at_home ip rule flush
at_home ip rule add pref 32766 lookup main; at_home ip rule add pref 32767 lookup default
within 5 opens blocked.example router || fail "the network is not back after the computer went down"
boot
within 30 opens blocked.example site || fail "the VPN did not return after a restart"
within 5 says_vpn || fail "the page lost the mode after a restart"
echo RU > "$work/country"; bezvpn egress check > "$work/egress.log"
shut blocked.example || fail "the ban is lost after a restart"
group=$(api /api/site-groups | python3 -I -c 'import json, sys; print(next(g["id"] for g in json.load(sys.stdin)["groups"] if g["name"] == "Test"))')
[[ $(groups "\"action\":\"delete\",\"id\":\"$group\"") != *'"Test"'* ]] || fail "the group is not deleted"
within 10 opens blocked.example site || fail "the site stays closed without the ban"

say "Off and back to a proxy"
bezvpn connection local --unverified; opens blocked.example router || fail "the tunnel stays after leaving the mode"
[[ $(at_home curl --silent --max-time 4 --proxy http://127.0.0.1:10809 http://blocked.example/) == site\ * ]] || fail "the proxy does not work after the tunnel"
bezvpn connection vpn --unverified; opens blocked.example site || fail "the second time"
bezvpn off; opens blocked.example router || fail "off"
at_home ip rule | diff "$work/rules-before" - || fail "rules are left"

say "Smart DNS: only the sites that need it"
group='{"name":"Blocked","domains":["blocked.example"],"enabled":true,"country":"any","strategy":"leastping"}'
[[ $(groups "\"action\":\"save\",\"group\":$group") == *'"Blocked"'* ]] || fail "the group of sites is not saved"
says_smart_dns() { [[ $(state) == *'"connection":"smart-dns"'* ]]; }
past_the_vpn() { [[ $(page direct.example) == "direct 10.50.0.2" ]]; }
bezvpn connection smart-dns --unverified || fail "Smart DNS does not come up"
opens blocked.example site || fail "a site that needs the VPN does not open with Smart DNS"
past_the_vpn || fail "an ordinary site goes through the VPN: $(page direct.example)"
opens nas.lan router || fail "a computer of the home network is out of reach with Smart DNS"
[[ $(page 93.184.0.10) == "site 10.50.0.2" ]] || fail "an address goes through the VPN"
within 5 says_smart_dns || fail "the page does not say that Smart DNS is on: $(state | head -c 300)"
if grep 'query\[' "$work/home-names.log" | tail -n 3 | grep blocked; then fail "the home network heard the name of a blocked site"; fi
bezvpn connection vpn --unverified
if past_the_vpn; then fail "the full VPN stays as narrow as Smart DNS"; fi
bezvpn connection smart-dns --unverified; past_the_vpn || fail "Smart DNS stays as wide as the full VPN"
opens blocked.example site || fail "Smart DNS after the full VPN"
bezvpn off; opens blocked.example router || fail "off after Smart DNS"

if [[ -x /usr/lib/systemd/systemd-resolved ]]; then
  say "Names go through systemd-resolved, as on Ubuntu and Fedora"
  inside systemd-sysusers; inside systemctl reload dbus; inside systemctl enable --now systemd-resolved || fail "systemd-resolved does not start"
  inside ln -sf /run/systemd/resolve/stub-resolv.conf /etc/resolv.conf
  inside resolvectl dns card0 10.50.0.1 && inside resolvectl default-route card0 yes || fail "resolvectl"
  asks() { [[ $(inside curl --silent --max-time 4 --noproxy '*' "http://$1/") == "$2 "* ]]; }
  asks blocked.example router || fail "the resolver does not work without the VPN"
  bezvpn connection vpn --unverified; : > "$work/home-names.log"; inside resolvectl flush-caches
  asks blocked.example site || fail "the resolver goes past the VPN"
  asks nas.lan router || fail "a computer of the home network has no name"
  bezvpn connection smart-dns --unverified; inside resolvectl flush-caches
  asks blocked.example site || fail "Smart DNS does not work with the resolver"
  [[ $(inside curl --silent --max-time 4 --noproxy '*' http://direct.example/) == "direct 10.50.0.2" ]] || fail "an ordinary site goes through the VPN with the resolver"
  bezvpn connection vpn --unverified; inside resolvectl flush-caches; : > "$work/home-names.log"; asks blocked.example site || fail "the full VPN after Smart DNS"
  if grep 'query\[' "$work/home-names.log" | grep -vE '(server\.example|nas\.lan) '; then fail "the home network heard the name of a site"; fi
  bezvpn off; inside resolvectl flush-caches
  asks blocked.example router || fail "the earlier DNS did not return"
  inside systemctl stop systemd-resolved
  inside sh -c "rm /etc/resolv.conf; echo 'nameserver 10.50.0.1' > /etc/resolv.conf"
fi

say "The kill switch"
bezvpn vpn kill-switch on
bezvpn connection vpn --unverified; opens blocked.example site || fail "the VPN does not open with the kill switch"
person systemctl --user stop bezvpn.service
shut direct.example && shut 93.184.0.10 || fail "the internet opened without the VPN"
# The door stays shut every moment while the administrator's part starts again.
at_home sh -c 'end=$(($(date +%s) + 6)); while [ "$(date +%s)" -lt "$end" ]; do ip rule | grep -q "^9103:" || echo open; done' > "$work/moments" &
watching=$!
inside systemctl kill --signal=KILL bezvpn-tunnel.service; sleep 2; inside systemctl restart bezvpn-tunnel.service
wait "$watching"
[[ ! -s $work/moments ]] || fail "the internet was open while the kill switch started again"
person systemctl --user start bezvpn.service
within 30 opens blocked.example site || fail "the VPN did not return under the kill switch"
halt
at_home nft flush ruleset; at_home ip rule flush
at_home ip rule add pref 32766 lookup main; at_home ip rule add pref 32767 lookup default
boot
within 30 opens blocked.example site || fail "the VPN did not return after a restart with the kill switch"
bezvpn off; opens direct.example direct || fail "off did not open the internet"

say "Remove"
bezvpn connection vpn --unverified
bezvpn remove --settings || fail "remove"
opens blocked.example router || fail "the tunnel stays after a removal"
left=$(inside find /usr/local/lib/bezvpn /var/lib/bezvpn /etc/systemd/system /etc/sudoers.d "$home/.local/share/bezvpn" "$home/.config/systemd" -name '*bezvpn*' 2>/dev/null || true)
[[ -z $left ]] || fail "left behind: $left"
say "Everything passed"
