#!/bin/bash
# A trial, not a test of the release: WhiteTransport as one more exit beside
# Xray, chosen by BezVPN alone. The computer, the lying home and the server are
# those of test-linux-vpn.sh. The far end of WhiteTransport lives in a network
# of its own, so a page names the exit that brought us there. Its messages go
# through a folder that both ends see, by the same code that carries them
# through a chat: no account and no real provider take part.
# The checks of BezVPN trust public authorities only, and the sites here have a
# certificate of their own: pack ARCHIVE from a build with
# fixtures/stand-trust.patch applied. Never release such a build.
# Settings: pause=10 (seconds between rounds of checks), patience=240, keep=DIR
# for the logs of WhiteTransport.
# Usage (root, on a disposable computer):
#   xray=PATH white=PATH/whitetransportd stand-white-transport.sh ARCHIVE USER [ROUNDS]
set -euo pipefail
export LC_ALL=C.UTF-8
archive=$(realpath "$1") user=$2 uid=$(id -u "$2") rounds=${3:-5}
. "$(dirname "$0")/fixtures/linux-computer.sh"
# The computer has a /tmp of its own; this folder both ends see, as one user.
shared=$(mktemp -d /srv/white.XXXXXX); chmod 755 "$shared"
trap 'code=$?; [[ -z ${keep:-} ]] || { inside cat /tmp/white.log > "$keep/client.log"; cp "$work/white-node.log" "$keep/node.log"; }; gone bvwhite; rm -rf "$shared"; (exit "$code"); cleanup' EXIT
bezvpn() { person bezvpn "$@"; }
# The rounds of checks refuse a site whose certificate is also an authority.
openssl() { if [[ $1 == req ]]; then command openssl "$@" -addext basicConstraints=critical,CA:FALSE; else command openssl "$@"; fi; }
clock() { date +%s%3N; }

say "A home, a server and the far end of WhiteTransport"
the_world
gone bvwhite; ip netns add bvwhite
ip link add white0 netns bvwhite type veth peer name white1 netns bvworld
ip netns exec bvwhite ip link set lo up; ip netns exec bvwhite ip addr add 10.60.0.2/24 dev white0
ip netns exec bvwhite ip link set white0 up; ip netns exec bvwhite ip route add default via 10.60.0.1
outside ip addr add 10.60.0.1/24 dev white1; outside ip link set white1 up
mkdir -p "$shared/box/control" "$shared/box/egress" /etc/netns/bvwhite; chmod -R 777 "$shared/box"
echo 'nameserver 1.1.1.1' > /etc/netns/bvwhite/resolv.conf
install -m 755 "$white" "$shared/whitetransportd"
python3 -I - "$work" "$shared" <<'PY'
import json, sys
work, shared = sys.argv[1:]
def carrier(name, role, **more):
    return {"id": f"white.{name}", "carrier_type": "file.mailbox", "role": role,
            "file_mailbox": {"dir": f"{shared}/box/{name}", **more}, "endpoint": {"id": f"white.{name}", "address": name}}
for role, api, socks in (("node", 17681, 17682), ("client", 17683, 17684)):
    open(f"{work}/white-{role}.json", "w").write(json.dumps({
        "role": role, f"{role}_id": f"stand-{role}", "listen_api": f"127.0.0.1:{api}", "socks_listen": f"127.0.0.1:{socks}",
        "enabled_carriers": ["white.control", "white.egress"],
        "carrier_configs": [carrier("control", "discovery"), carrier("egress", "egress", allow_egress=True)],
        "bootstrap_secret": "stand-only", "upstream_proxy": {"url": "", "client_egress_only": True, "apply_to_carriers": False}}))
PY
chmod 644 "$work"/white-*.json
WT_CAPABILITY_SCORING=1 ip netns exec bvwhite setpriv --reuid="$user" --regid="$user" --init-groups "$shared/whitetransportd" --config "$work/white-node.json" --serve > "$work/white-node.log" 2>&1 &
the_home_lies
boot

say "The client of an ordinary user, and WhiteTransport as its reserve"
person mkdir /tmp/package
person tar --extract --gzip --directory /tmp/package < "$archive"
person sh -c "/tmp/package/*/setup 'vless://$id@server.example:4430?type=tcp&security=none&encryption=none#Home'" || fail "setup"
bezvpn profile all > /dev/null; bezvpn connection local --unverified
cat "$work/white-client.json" | person sh -c 'umask 077; cat > /tmp/white.json'
person systemd-run --quiet --user --collect --unit=white --property=StandardError=append:/tmp/white.log --setenv=WT_CAPABILITY_SCORING=1 "$shared/whitetransportd" --config /tmp/white.json --serve
white() { at_home curl --silent --max-time 30 --noproxy '*' "http://127.0.0.1:17683/v1/$1" "${@:2}"; }
sees_node() { [[ $(white nodes) == *stand-node* ]]; }
within 30 sees_node || fail "WhiteTransport does not find its far end"
white session/connect -X POST -H 'Content-Type: application/json' -d '{"node_id":"stand-node"}' > /dev/null
alone() { [[ $(at_home curl --silent --max-time 15 --noproxy '' --proxy socks5h://127.0.0.1:17684 http://93.184.0.10/) == "site 10.60.0.2" ]]; }
within 30 alone || fail "WhiteTransport alone carries nothing: $(white status | head -c 400)"
bezvpn source reserve socks5://127.0.0.1:17684 WhiteTransport || fail "the reserve is refused"

exit_now() { at_home curl --silent --max-time 12 --noproxy '' --proxy http://127.0.0.1:10809 http://blocked.example/ || true; }
by_server() { [[ $(exit_now) == "site 93.184."* ]]; }
by_white() { [[ $(exit_now) == "site 10.60.0.2" ]]; }
engine() { inside pgrep -x xray | sort | tr '\n' ' '; }
within 20 by_server || fail "the server does not work: $(exit_now)"
before=$(engine)
# The usual pause between rounds of checks is 300 seconds; a trial does not wait.
heal=$home/.local/share/bezvpn/auto-heal
inside sh -c "echo '{\"backgroundEnabled\":true,\"intervalSeconds\":${pause:-10}}' > $heal.json; chown $user $heal.json"
last_round() { inside python3 -I -c 'import json, sys
state = json.load(open(sys.argv[1])); print(state.get("status"), state.get("detail"))
for row in state.get("checks", []): print({key: row.get(key) for key in ("group", "endpoint", "reachable", "latencyMs", "probeFailures")})' "$heal-state.json"; }

say "The server is lost and comes back, $rounds times; nobody presses anything"
for round in $(seq "$rounds"); do
  start=$(clock); lose_server
  within "${patience:-240}" by_white || fail "round $round: BezVPN does not move to WhiteTransport: $(last_round)"
  away=$(($(clock) - start)); start=$(clock); find_server
  within "${patience:-240}" by_server || fail "round $round: BezVPN does not come back: $(last_round)"
  echo "round $round: to WhiteTransport $away ms, back $(($(clock) - start)) ms"
done
[[ $(engine) == "$before" ]] || echo "NOTE: the engine was started again: $before -> $(engine)"

at_home ps -o rss=,args= -C whitetransportd,xray | cut -c1-90

say "WhiteTransport ends while the server works"
person systemctl --user stop white.service
by_server || fail "the end of WhiteTransport touched the rest"
echo PASSED
