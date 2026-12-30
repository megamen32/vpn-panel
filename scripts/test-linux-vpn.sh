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
. "$(dirname "$0")/fixtures/linux-computer.sh"

say "A home with a router and a computer that starts"
the_world
the_home_lies
boot

say "The client of an ordinary user"
person mkdir /tmp/package
person tar --extract --gzip --directory /tmp/package < "$archive"
link="vless://$id@server.example:4430?type=tcp&security=none&encryption=none#Home"
person sh -c "/tmp/package/*/setup '$link'" || fail "setup"
bezvpn() { person bezvpn "$@"; }
# The usual mode, Smart, leads only the chosen sites through the VPN.
everything() { bezvpn profile all > /dev/null || fail "all sites through the VPN"; }
everything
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

[[ -z $(inside find / -xdev -name 'sing-box*' -path '*bezvpn*' 2>/dev/null) ]] || fail "a second engine came along"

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
# The engine starts again to close what was open through that country.
within 5 opens direct.example direct || fail "the ban closed the other sites"
bezvpn connection local --unverified
closed_to_proxy && proxied direct.example direct || fail "the ban does not work without the full VPN"
echo FI > "$work/country"; bezvpn egress check > "$work/egress.log"
proxied blocked.example site || fail "the site stays closed after the exit changed: $(api /api/egress)"
# What the page gives Telegram: its own proxy goes through the VPN while the system does not.
socks=$(api /api/status | python3 -I -c 'import json, sys; print(json.load(sys.stdin)["proxy"]["socks"])')
through_socks() { at_home curl --silent --max-time 4 --proxy "$socks" http://blocked.example/; }
proxy_recovered() { [[ $(through_socks) == "site "* ]]; }
within 15 proxy_recovered || fail "a program with the proxy $socks does not recover through the VPN in the mode without it"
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

say "Chrome tells of a site that does not open"
# The words of the extension, given the way Chrome gives them.
extension() { person python3 -I -c '
import json, pathlib, struct, subprocess, sys
place = pathlib.Path.home() / ".config/google-chrome/NativeMessagingHosts/com.bezrabotnyi.bez.recovery.json"
host = json.loads(place.read_text())
def ask(**words):
    text = json.dumps({"version": 1, "id": "check", **words}).encode()
    done = subprocess.run([host["path"], host["allowed_origins"][0]], input=struct.pack("=I", len(text)) + text, capture_output=True, check=True)
    return json.loads(done.stdout[4:])
state = ask(op="status")
way = {key: state["browserProxy"][key] for key in ("port", "revision")} if "browserProxy" in state else None
print(json.dumps(ask(op="repair", method="GET", host=sys.argv[1], browserIngress=way) if way else state, separators=(",", ":")))' "$@"; }
bezvpn profile smart > /dev/null || fail "the usual mode"
bezvpn connection local --unverified; bezvpn browser install > /dev/null || fail "Chrome cannot be told about the client"
# An ordinary site: its page names the address that asked.
from_home() { [[ $(at_home curl --silent --max-time 4 --proxy http://127.0.0.1:10809 http://direct.example/) == "direct 10.50.0.2" ]]; }
from_home || fail "an ordinary site goes through the VPN: $(bezvpn site direct.example)"
bezvpn site direct.example vpn > /dev/null && proxied direct.example direct && ! from_home || fail "one site is not led through the VPN: $(bezvpn site direct.example)"
bezvpn site direct.example default > /dev/null && from_home || fail "the choice for one site is not forgotten: $(bezvpn site direct.example)"
inside cat "$home/.local/share/bezvpn/README.md" | cmp - <(bezvpn help full) || fail "the guide is not next to the settings"
[[ $(extension blocked.example) == *'"enabled":false'* ]] || fail "a site is touched although the person has not allowed it: $(extension blocked.example)"
bezvpn heal on > /dev/null || fail "heal on"
[[ $(extension blocked.example) == *'"status":"repaired"'* ]] || fail "the closed site is not led through the VPN: $(extension blocked.example)"
[[ $(bezvpn heal list) == *blocked.example* ]] || fail "nothing is written down: $(bezvpn heal list)"
bezvpn heal off > /dev/null || fail "heal off"
bezvpn off; everything

say "Another program for the time when no server works"
# It has a way of its own to the internet, like WhiteTransport.
person sh -c 'cat > /tmp/program.json' <<JSON
{"log":{"loglevel":"error"},"inbounds":[{"listen":"127.0.0.1","port":1080,"protocol":"socks"}],
"outbounds":[{"protocol":"vless","settings":{"address":"127.0.0.1","port":4450,"id":"$id","encryption":"none"},"streamSettings":{"sockopt":{"dialerProxy":"way"}}},
{"tag":"way","protocol":"freedom","settings":{"redirect":"93.184.0.5:4450"}}]}
JSON
engine=$(person sh -c 'find ~/.local -type f -name xray -perm -u+x | head -n 1')
program() { person systemctl --user stop program.service 2>/dev/null || true; [[ $1 == stop ]] || person systemd-run --quiet --user --collect --unit=program "$engine" run -config /tmp/program.json; }
reserve() { bezvpn source reserve socks5://127.0.0.1:1080 WhiteTransport; }
bezvpn connection local --unverified
reason=$(reserve 2>&1) && fail "a program that is not there was accepted"
[[ $reason == *"Сначала запустите"* ]] || fail "the absent program is not explained: $reason"
program start; within 10 reserve || fail "the program was not accepted: $(reserve 2>&1)"
program stop; proxied blocked.example site || fail "the program is used although a server works"
lose_server; closed_to_proxy || fail "the server is not lost"
# This is when a person looks for another way, and nothing works to check it by.
bezvpn source remove source-reserve-socks-1080 || fail "the program does not leave the list without a server"
program start; within 10 reserve || fail "the program was not accepted without a server: $(reserve 2>&1)"
bezvpn source use source-reserve-socks-1080 || fail "the program cannot be chosen"
within 5 proxied blocked.example site || fail "the site does not open through the program"
# Its own traffic would go round through the tunnel, so there it takes no part.
bezvpn connection vpn --unverified; shut blocked.example || fail "the program works in the full VPN"
find_server; bezvpn source use all; within 10 opens blocked.example site || fail "the servers do not return"
bezvpn connection local --unverified
program stop; opens direct.example direct && proxied blocked.example site || fail "the end of the program touched the rest"
bezvpn source remove source-reserve-socks-1080 || fail "the program does not leave the list"

say "Smart DNS: only the sites that need it"
group='{"name":"Blocked","domains":["blocked.example"],"enabled":true,"country":"any","strategy":"leastping"}'
[[ $(groups "\"action\":\"save\",\"group\":$group") == *'"Blocked"'* ]] || fail "the group of sites is not saved"
says_smart_dns() { [[ $(state) == *'"connection":"smart-dns"'* ]]; }
past_the_vpn() { [[ $(page direct.example) == "direct 10.50.0.2" ]]; }
bezvpn connection smart-dns --unverified || fail "Smart DNS does not come up"
opens blocked.example site || fail "a site that needs the VPN does not open with Smart DNS"
past_the_vpn || fail "an ordinary site goes through the VPN: $(page direct.example)"
card() { at_home ip -oneline link show bezvpn0 | cut --delimiter=: --fields=1; }
steady() { local before; before=$(card); sleep 2; [[ -n $before && $(card) == "$before" ]]; }
steady || fail "the tunnel of Smart DNS opens again and again"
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
  # A single question in UDP can be lost, the resolver repeats it after five
  # seconds. How many are lost is counted in test-full-tunnel.sh.
  asks() { [[ $(inside curl --silent --max-time 9 --noproxy '*' "http://$1/") == "$2 "* ]]; }
  asks blocked.example router || fail "the resolver does not work without the VPN"
  # On a busy computer the resolver learns of the tunnel late.
  inside sh -c 'cat > /run/slow; cp /usr/bin/resolvectl /run/resolvectl; chmod 755 /run/slow; mount --bind /run/slow /usr/bin/resolvectl' <<'END'
#!/bin/sh
case " $* " in *" bezvpn0 "*) sleep 0.3;; esac
exec /run/resolvectl "$@"
END
  bezvpn connection vpn --unverified; : > "$work/home-names.log"; inside resolvectl flush-caches
  asks blocked.example site || fail "the resolver goes past the VPN"
  asks nas.lan router || fail "a computer of the home network has no name"
  bezvpn connection smart-dns --unverified; inside resolvectl flush-caches
  asks blocked.example site || fail "Smart DNS does not work with the resolver"
  steady || fail "the tunnel of Smart DNS opens again and again with the resolver"
  [[ $(inside curl --silent --max-time 4 --noproxy '*' http://direct.example/) == "direct 10.50.0.2" ]] || fail "an ordinary site goes through the VPN with the resolver"
  bezvpn connection vpn --unverified; inside resolvectl flush-caches; : > "$work/home-names.log"; asks blocked.example site || fail "the full VPN after Smart DNS"
  if grep 'query\[' "$work/home-names.log" | grep -vE '(server\.example|nas\.lan) '; then fail "the home network heard the name of a site"; fi
  bezvpn off; inside resolvectl flush-caches
  asks blocked.example router || fail "the earlier DNS did not return"
  # The resolver never learns of the tunnel: Smart DNS must not say that it works.
  inside sh -c 'cat > /run/slow' <<'END'
#!/bin/sh
case "$*" in "dns bezvpn0") ;; *" bezvpn0 "*) exit 0;; esac
exec /run/resolvectl "$@"
END
  reason=$(bezvpn connection smart-dns 2>&1) && fail "Smart DNS says that it works while names go past it"
  [[ $reason == *"имена сайтов"* ]] || fail "the reason is not named: $reason"
  says_smart_dns && fail "the page says that Smart DNS is on"
  inside resolvectl flush-caches; asks blocked.example router || fail "the ordinary internet is not back after the refusal"
  # The full VPN lets no question out by itself, with the kill switch as well.
  for switch in off on; do
    bezvpn vpn kill-switch $switch; bezvpn connection vpn --unverified; inside resolvectl flush-caches; : > "$work/home-names.log"
    inside curl --silent --max-time 4 --noproxy '*' --output /dev/null http://blocked.example/ || true
    if grep 'query\[' "$work/home-names.log" | grep -vE '(server\.example|nas\.lan) '; then fail "the home network heard the name of a site, kill switch $switch"; fi
    bezvpn off
  done
  bezvpn vpn kill-switch off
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

say "An invitation of a site"
kept() { inside cat "$home/.local/share/bezvpn/$1"; }
# The account has the same server under a name of its own.
python3 -I - <(kept config-base.json) <(kept config.json) > "$work/account.json" <<'PY'
import json, sys
base, now = (json.load(open(path)) for path in sys.argv[1:])
server = next(o for o in now["outbounds"] if o["protocol"] == "vless") | {"tag": "account-server"}
base["outbounds"].insert(0, server)
for balancer in base["routing"]["balancers"]: balancer |= {"selector": ["account-server"], "fallbackTag": "account-server"}
print(json.dumps(base))
PY
link=https://panel.example/join/AAAA-BBBB-CCCC
bezvpn source add "$link-GGGG" || fail "the invitation did not sign in"
bezvpn source remove "$(bezvpn source list | cut -d' ' -f1)" || fail "the old subscription does not leave"
bezvpn connection local --unverified
proxied blocked.example site || fail "the server of the account does not work"
[[ $(bezvpn source list --json) == *'"site":"panel.example"'* ]] || fail "the page does not name the site of the account"
bezvpn source add "$link-GGGG" | grep -q 'уже подключён' || fail "the same link does not work twice on the same computer"
reason=$(bezvpn source add "$link-NNNN" 2>&1) && fail "the account was replaced without a question"
[[ $reason == *--replace* ]] || fail "the way to replace the account is not named: $reason"
if bezvpn source join "$link-NNNN" --replace 2> /dev/null; then fail "an account without servers was accepted"; fi
kept native-client.json | grep -q GGGG || fail "the earlier account did not return"
proxied blocked.example site || fail "the earlier connection did not return"
at_home curl --silent --noproxy '*' --max-time 5 --cacert "$work/world.pem" --data '{"device":"somebody-else-1"}' "https://panel.example/join/AAAABBBBCCCCTTTT" > /dev/null
reason=$(bezvpn source join "$link-TTTT" --replace 2>&1) && fail "a used link was accepted"
[[ $reason == *"другом устройстве"* ]] || fail "a used link is not explained: $reason"

say "Remove"
bezvpn connection vpn --unverified
bezvpn remove --settings || fail "remove"
opens blocked.example router || fail "the tunnel stays after a removal"
left=$(inside find /usr/local/lib/bezvpn /var/lib/bezvpn /etc/systemd/system /etc/sudoers.d "$home/.local/share/bezvpn" "$home/.config/systemd" "$home/.config/google-chrome" \( -name '*bezvpn*' -o -name 'com.bezrabotnyi.*' \) 2>/dev/null || true)
[[ -z $left ]] || fail "left behind: $left"
say "Everything passed"
