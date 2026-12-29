#!/bin/bash
# The full VPN in a network of its own, made of two network namespaces: the
# client's computer and the world behind a home router whose DNS lies.
# Protects: names of sites never reach the home network, the internet returns
# after every kind of crash, the kill switch does not open it silently.
# Usage (root): test-full-tunnel.sh BEZ_NATIVE_XRAY XRAY SING_BOX [USER]
# sing-box is only the other end of TUIC and what an earlier version has left.
set -euo pipefail
export LC_ALL=C.UTF-8
own=$1 xray=$2 sing_box=$3 user=${4:-nobody}
work=$(mktemp -d)
state=/var/lib/bezvpn/tunnel.json run=/run/bezvpn programs=/usr/local/lib/bezvpn
[[ ! -e $state && ! -e $programs ]] || { echo "the full VPN is already installed here" >&2; exit 2; }

say() { printf '\n== %s\n' "$*"; }
fail() { cut -c1-170 "$work/wire.txt" | tail -90 >&2 || true; at_home ip -6 rule >&2; at_home ip -br addr >&2; echo "FAILED: $*" >&2; tail -n 6 "$work"/*.log >&2 || true; exit 1; }
cleanup() { code=$?; gone bvhome; gone bvworld; rm -rf "$work" "$programs" /var/lib/bezvpn "$run"; exit "$code"; }
. "$(dirname "$0")/fixtures/lying-home-network.sh"
trap cleanup EXIT
no_tunnel() { ! at_home ip link show bezvpn0; }

say "A home with a router and the world behind it"
the_world
the_home_lies
opens direct.example direct || fail "the ordinary internet does not work"

say "The engine of an ordinary user and the administrator's part"
folder="$work/client"; install -d -o "$user" -m 700 "$folder"; chmod 711 "$work"
cat > "$folder/config.json" <<JSON
{"log":{"loglevel":"warning","access":"none"},
"inbounds":[{"tag":"socks-in","listen":"127.0.0.1","port":10808,"protocol":"socks","settings":{"auth":"noauth","udp":true}}],
"outbounds":[{"tag":"server","protocol":"vless","settings":{"vnext":[{"address":"server.example","port":4430,"users":[{"id":"$id","encryption":"none"}]}]}},{"tag":"direct","protocol":"freedom"}],
"routing":{"domainStrategy":"IPIfNonMatch","rules":[{"type":"field","domain":["domain:direct.example"],"outboundTag":"direct"},{"type":"field","ip":["geoip:private"],"outboundTag":"direct"},{"type":"field","network":"tcp,udp","outboundTag":"server"}]}}
JSON
chown "$user" "$folder/config.json"
engine() { at_home setpriv --reuid="$user" --clear-groups "$own" proxy "$xray" "$folder/config.json" past-tunnels > "$work/engine.log" 2>&1 & }
tunnel() { at_home "$programs/tunnel" tunnel serve > "$work/tunnel.log" 2>&1 & }
request() { printf '{"socksPort":10808,"servers":["server.example"],"killSwitch":%s}' "$1" > "$state"; }
of_ours() { ip netns pids bvhome | while read -r pid; do if [[ $(readlink "/proc/$pid/exe") == "$1" ]]; then echo "$pid"; fi; done; }
# Ends every process of a program. One may end by itself just before that.
end() { local pid; for pid in $(of_ours "$1"); do kill "${2:--TERM}" "$pid" 2>/dev/null || [[ ! -e /proc/$pid ]] || return 1; done; }
# The same for a program that has to be running.
strike() { [[ $(of_ours "$1") ]] || fail "nothing to end: $1"; end "$@"; }
# systemd calls `settle` after every end of the service.
stop() { end "$programs/tunnel" "${1:--TERM}"; while [[ $(of_ours "$programs/tunnel") ]]; do sleep 0.1; done; at_home "$programs/tunnel" tunnel settle; }
install -d "$programs" /var/lib/bezvpn "$run"
install -m 755 "$own" "$programs/tunnel"; install -m 755 "$xray" "$programs/xray"
at_home ip rule > "$work/rules-before"
request false
at_home tcpdump --immediate-mode -lni any "port 53 or port 80 or port 4430" > "$work/wire.txt" 2>/dev/null &
sleep 1; engine; tunnel
within 10 opens blocked.example site || fail "the blocked site does not open through the VPN"

say "Every kind of traffic goes where it should"
: > "$work/home-names.log"
outside tcpdump --immediate-mode -lni home -w "$work/wire.pcap" 'port 53 or port 853' 2>/dev/null &
sleep 1
opens blocked.example site || fail "the blocked site"
[[ $(page direct.example) == "direct 10.50.0.2" ]] || fail "a site without a VPN does not go directly"
[[ $(page 93.184.0.10) == site\ 93.184.* ]] || fail "an address goes past the VPN"
opens nas.lan router || fail "a computer of the home network is out of reach"
if [[ $six ]]; then [[ $(page '[2a00:1450::10]') == six\ 2a00:* ]] || fail "IPv6 goes past the VPN"; fi
cat > "$work/ask.py" <<'PY'
import socket, sys
kind, address, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
wire = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); wire.settimeout(3)
if kind == "bound": wire.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, b"card0")
question = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x06secret\x07example\x00\x00\x01\x00\x01"
try: wire.sendto(question if port == 53 else b"hello ", (address, port)); print(wire.recv(512)[6:])
except OSError as error: sys.exit(str(error))
PY
at_home python3 -I "$work/ask.py" free 93.184.0.10 7 | grep -q 93.184 || fail "UDP does not go through the VPN"
# A call ends, and a question about a name gets the same port.
at_home python3 -I - <<'PY' || fail "a question from the port of an earlier call is lost"
import socket
def ask(address, port, words):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as wire:
        wire.settimeout(3); wire.bind(("", 40404)); wire.connect((address, port)); wire.send(words); return wire.recv(512)
ask("93.184.0.10", 7, b"hello")
ask("10.50.0.1", 53, b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07blocked\x07example\x00\x00\x01\x00\x01")
PY
# One lost question is five seconds of waiting for a site.
cat > "$work/names.py" <<'PY'
import socket, sys, time
# A busy computer may keep an answer for a second; a person waits five.
waits = []
for number in range(20000):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as wire:
        wire.settimeout(5); wire.connect(("10.50.0.1", 53)); asked = time.monotonic()
        wire.send(number.to_bytes(2, "big") + b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07blocked\x07example\x00\x00\x01\x00\x01")
        try: wire.recv(512)
        except TimeoutError: pass
        waits.append((time.monotonic() - asked, number))
longest = ", ".join(f"{wait:.2f} s for question {number}" for wait, number in sorted(waits, reverse=True)[:5])
lost = sum(wait >= 5 for wait, _ in waits)
print(f"{lost} of {len(waits)} questions got no answer; the longest: {longest}")
sys.exit(bool(lost))
PY
at_home python3 -I "$work/names.py" || fail "questions about names are lost"
if at_home python3 -I "$work/ask.py" bound 10.50.0.1 53 2>/dev/null; then fail "a program tied to the card asked the home network"; fi
sleep 0.5
grep 'query\[' "$work/home-names.log" | grep -vE '(server\.example|nas\.lan) ' && fail "the home network heard the name of a site"
if tcpdump -nr "$work/wire.pcap" 2>/dev/null | grep -E 'blocked|direct|secret'; then fail "a name of a site was on the wire"; fi

say "The carrier is killed, then the whole administrator's part"
strike "$programs/xray" -9
within 10 opens blocked.example site || fail "the tunnel did not return"
stop -9
within 5 opens blocked.example router || fail "the ordinary internet did not return after a crash"
tunnel
within 10 opens blocked.example site || fail "the tunnel did not return after a restart"

say "The engine dies for good"
strike "$own"
within 30 opens blocked.example router || fail "the ordinary internet did not return without the engine"
engine
within 10 opens blocked.example site || fail "the tunnel did not follow the engine"

say "Off leaves nothing behind"
nothing_left() {
  within 5 no_tunnel || fail "the tunnel is still there"
  within 5 opens blocked.example router || fail "the ordinary internet did not return"
  at_home ip rule | diff "$work/rules-before" - || fail "routing rules are left"
  [[ -z $(at_home ip route show table all | grep bezvpn0) ]] || fail "routes are left"
}
stop; nothing_left

say "Smart DNS: only the sites that need it"
printf '{"socksPort":10808,"servers":["server.example"],"killSwitch":false,"names":[["direct",["open.blocked.example"],[]],["proxy",["blocked.example"],[]],["block",[],["ads.example"]]]}' > "$state"
tunnel
within 10 opens blocked.example site || fail "a chosen site does not open with Smart DNS"
[[ $(page direct.example) == "direct 10.50.0.2" ]] || fail "an ordinary site goes through the VPN"
[[ $(page 93.184.0.10) == "site 10.50.0.2" ]] || fail "an address goes through the VPN"
opens nas.lan router || fail "a computer of the home network is out of reach with Smart DNS"
asked() { at_home dig +time=2 +tries=1 "$@" @10.50.0.1; }
[[ $(asked +short blocked.example) == 198.1[89].* ]] || fail "a chosen site has no stand-in"
[[ $(asked +short +tcp blocked.example) == 198.1[89].* ]] || fail "a question over TCP goes past the tunnel"
[[ $(asked +short open.blocked.example) == 10.50.0.9 ]] || fail "an exception gets a stand-in"
[[ $(asked ads.example) == *NXDOMAIN* ]] || fail "a blocked name has an address"
asked HTTPS blocked.example | grep -q 'status: NOERROR' || fail "a side record is not answered"
at_home timeout 2 bash -c ': < /dev/tcp/10.50.0.1/853' 2>/dev/null && fail "the resolver is reachable over TLS"
stop; nothing_left

say "What an earlier version has left still works"
mv "$programs/xray" "$programs/kept"; install -m 755 "$sing_box" "$programs/sing-box"
request false; tunnel
within 10 opens blocked.example site || fail "the earlier carrier does not work"
stop; nothing_left
rm "$programs/sing-box"; mv "$programs/kept" "$programs/xray"
[[ -z $(at_home nft list tables | grep -v ' filter$') ]] || fail "firewall rules are left"

say "A firewall that refuses incoming connections"
for wall in iptables ${six:+ip6tables}; do
  at_home $wall -P INPUT DROP
  at_home $wall -A INPUT -i lo -j ACCEPT
  at_home $wall -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
done
tunnel
within 10 opens blocked.example site || fail "the firewall stops the VPN"
stop
at_home iptables -F INPUT; at_home iptables -P INPUT ACCEPT

say "Hysteria 2, which speaks UDP and QUIC"
cp "$folder/config.json" "$work/vless.json"
python3 -I - "$folder/config.json" "$id" <<'PY'
import json, sys
path, password = sys.argv[1:]
settings = json.load(open(path))
settings["outbounds"][0] = {
    "tag": "server", "protocol": "hysteria",
    "settings": {"version": 2, "address": "server.example", "port": 4440},
    "streamSettings": {"network": "hysteria", "security": "tls",
        "hysteriaSettings": {"version": 2, "auth": password},
        "tlsSettings": {"serverName": "server.example", "alpn": ["h3"], "useSystemCA": True}}}
json.dump(settings, open(path, "w"))
PY
end "$own"; sleep 0.5
export SSL_CERT_FILE="$work/world.pem"; engine; unset SSL_CERT_FILE; tunnel
within 10 opens blocked.example site || fail "a site does not open through Hysteria 2"
at_home python3 -I "$work/ask.py" free 93.184.0.10 7 | grep -q 93.184 || fail "UDP does not go through Hysteria 2"
stop; end "$own"; sleep 0.5

say "TUIC, which sing-box carries beside the engine"
beside="$(dirname "$xray")/sing-box"
python3 -I - "$work" "$folder/config.json" "$id" <<'PY'
import json, pathlib, sys
work, path, id = pathlib.Path(sys.argv[1]), sys.argv[2], sys.argv[3]
pem = str(work / "world.pem")
(work / "tuic.json").write_text(json.dumps({
    "log": {"level": "warn"},
    "inbounds": [{"type": "tuic", "listen": "93.184.0.5", "listen_port": 4450,
        "users": [{"uuid": id, "password": "secret"}],
        "tls": {"enabled": True, "alpn": ["h3"], "certificate_path": pem, "key_path": str(work / "world.key")}}],
    "dns": {"servers": [{"type": "udp", "tag": "names", "server": "1.1.1.1"}]},
    "outbounds": [{"type": "direct"}], "route": {"default_domain_resolver": "names"}}))
settings = json.load(open(work / "vless.json"))
settings["outbounds"][0] = {
    "tag": "server", "protocol": "vless",
    "settings": {"vnext": [{"address": "127.0.0.1", "port": 28114, "users": [{"id": id, "encryption": "none"}]}]},
    "bezBeyond": {"type": "tuic", "tag": "server", "server": "server.example", "server_port": 4450,
        "uuid": id, "password": "secret", "tls": {"enabled": True, "server_name": "server.example",
            "alpn": ["h3"], "certificate": open(pem).read().splitlines()}}}
json.dump(settings, open(path, "w"))
PY
outside "$beside" run -c "$work/tuic.json" > "$work/tuic.log" 2>&1 &
engine; tunnel
within 15 opens blocked.example site || fail "a site does not open through TUIC"
at_home python3 -I "$work/ask.py" free 93.184.0.10 7 | grep -q 93.184 || fail "UDP does not go through TUIC"
strike "$beside" -9
within 20 opens blocked.example site || fail "the VPN did not return after sing-box was killed"
strike "$own" -9; sleep 0.5
[[ -z $(of_ours "$beside") ]] || fail "sing-box outlived the client"
stop
cat "$work/vless.json" > "$folder/config.json"; engine

say "The kill switch"
request true; tunnel
within 10 opens blocked.example site || fail "the VPN does not work with the kill switch"
strike "$own"; strike "$programs/xray" -9
for _ in 1 2 3; do shut 93.184.0.10 && shut direct.example || fail "the internet opened silently"; done
opens 10.50.0.9 router || fail "the kill switch closed the home network"
stop -9; sleep 1
shut 93.184.0.10 || fail "a crash opened the internet silently"
tunnel; engine
within 15 opens blocked.example site || fail "the VPN did not return"
stop
shut 93.184.0.10 || fail "a stop of the service alone opened the internet"
at_home "$programs/tunnel" tunnel off
within 5 opens direct.example direct || fail "switching off did not open the internet"
at_home ip rule | diff "$work/rules-before" - || fail "the kill switch left its rules"
say "Everything passed"
