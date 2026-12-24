#!/bin/bash
# Installs the packed Linux client for the current user under the real systemd,
# breaks it, switches the desktop proxy, updates and removes it.
# Protects: the connection returns after a crash, the earlier proxy comes back
# exactly, and nothing stays after a removal.
# Usage: test-linux-client.sh ARCHIVE. OFFLINE=1 where no site can be opened.
set -euo pipefail
export LC_ALL=C.UTF-8 XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"
export DBUS_SESSION_BUS_ADDRESS="${DBUS_SESSION_BUS_ADDRESS:-unix:path=$XDG_RUNTIME_DIR/bus}"
work=$(mktemp -d)
state="$HOME/.local/share/bezvpn"
units="$HOME/.config/systemd/user"
bezvpn="$HOME/.local/bin/bezvpn"
server=
[[ ! -e $state && ! -e $bezvpn ]] || { echo "BezVPN is already installed here" >&2; exit 2; }

say() { printf '\n== %s\n' "$*"; }
fail() { echo "FAILED: $*" >&2; tail -n 30 "$state"/runtime-jobs/*.log 2>/dev/null >&2 || true; exit 1; }
cleanup() {
  code=$?
  systemctl --user unset-environment XDG_CURRENT_DESKTOP || true
  if [[ -x $bezvpn ]]; then "$bezvpn" remove --settings || true; fi
  if [[ -n $server ]]; then kill "$server" 2>/dev/null || true; fi
  rm -rf "$work" "$units/bezvpn-update.service.d"
  exit "$code"
}
trap cleanup EXIT
# Tries for up to ten seconds.
soon() { for _ in $(seq 50); do if "$@" >/dev/null 2>&1; then return 0; fi; sleep 0.2; done; return 1; }
listens() { timeout 1 bash -c "exec 3<>/dev/tcp/127.0.0.1/$1"; }
silent() { ! listens "$1"; }
engine() { pgrep -u "$(id -u)" -f "$state/bin/xray run"; }
on() { "$bezvpn" connection "$1" ${OFFLINE:+--unverified}; }

say "A server on this very machine"
tar --extract --gzip --file "$1" --directory "$work"
package=$(echo "$work"/BezVPN-*)
address=$(hostname -I | awk '{print $1}')
id=7c1d3c3e-3d53-4d5b-9f0e-6d2a9a1c1f11
cat > "$work/server.json" <<JSON
{"log":{"loglevel":"warning"},"outbounds":[{"protocol":"freedom"}],"inbounds":[{"listen":"$address","port":24430,"protocol":"vless",
"settings":{"clients":[{"id":"$id"}],"decryption":"none"},"streamSettings":{"network":"tcp"}}]}
JSON
"$package/engine/xray" run -config "$work/server.json" > "$work/server.log" 2>&1 &
server=$!
link="vless://$id@$address:24430?type=tcp&security=none&encryption=none#Local"

say "Install with a subscription and connect"
"$package/setup" "$link"
soon listens 28110 || fail "the page does not answer"
on local
listens 10808 && listens 10809 || fail "the proxy does not listen"

say "The engine is killed, then its supervisor"
kill -9 "$(engine)"
soon listens 10809 || fail "the engine did not return"
pkill -9 -u "$(id -u)" -f 'bez-native-xray proxy'
sleep 1
soon listens 10809 || fail "the supervisor did not return"

say "A hold stops the engine and the end of the hold brings it back"
echo '{}' > "$state/STOP.json"
soon silent 10809 || fail "the hold did not stop the engine"
rm "$state/STOP.json"
soon listens 10809 || fail "the engine did not return after the hold"

say "The system proxy of GNOME"
gnome() { gsettings list-recursively org.gnome.system.proxy | sort; }
gsettings set org.gnome.system.proxy.http host office.example
gsettings set org.gnome.system.proxy.http port 3128
gnome > "$work/gnome-before"
systemctl --user set-environment XDG_CURRENT_DESKTOP=ubuntu:GNOME
if [[ -n ${OFFLINE:-} ]]; then on global; else "$bezvpn" on; fi
[[ $(gsettings get org.gnome.system.proxy mode) == "'manual'" ]] || fail "the proxy is not switched on"
[[ $(gsettings get org.gnome.system.proxy.https port) == 10809 ]] || fail "the proxy has another port"

say "An update keeps the connection and the proxy"
"$package/setup"
soon listens 10809 || fail "the engine did not return after the update"
[[ $(gsettings get org.gnome.system.proxy mode) == "'manual'" ]] || fail "the update lost the proxy"

say "Off gives the earlier proxy back"
"$bezvpn" off
silent 10809 || fail "the engine still listens"
gnome | diff "$work/gnome-before" - || fail "the earlier GNOME proxy did not return"

if command -v kwriteconfig6 kwriteconfig5 >/dev/null; then
  say "The system proxy of KDE"
  file="$HOME/.config/kioslaverc"
  [[ ! -e $file ]] || fail "KDE already has its own proxy settings here"
  printf '[Proxy Settings]\nProxyType=2\n' > "$file"
  systemctl --user set-environment XDG_CURRENT_DESKTOP=KDE
  on global
  grep -qx 'ProxyType=1' "$file" && grep -qx 'httpsProxy=http://127.0.0.1 10809' "$file" || fail "KDE has no proxy"
  "$bezvpn" off
  grep -qx 'ProxyType=2' "$file" || fail "the earlier KDE proxy did not return"
  if grep -q '127.0.0.1' "$file"; then fail "KDE still knows our port"; fi
  rm "$file"
fi

say "Remove, also while an update is running"
mkdir -p "$units/bezvpn-update.service.d"
"$bezvpn" auto-update reconcile
printf '[Service]\nExecStart=\nExecStart=/bin/sleep 300\n' > "$units/bezvpn-update.service.d/test.conf"
systemctl --user daemon-reload
systemctl --user start --no-block bezvpn-update.service
soon systemctl --user --quiet is-active bezvpn-update.timer || fail "updates are not on"
"$bezvpn" remove --settings
rm -r "$units/bezvpn-update.service.d"
systemctl --user daemon-reload
if pgrep -u "$(id -u)" -f '^/bin/sleep 300'; then fail "the update still runs"; fi
for path in "$state" "$bezvpn" "$HOME/.local/lib/bezvpn" "$units"/bezvpn* "$units"/*.wants/bezvpn*; do
  [[ ! -e $path && ! -L $path ]] || fail "left behind: $path"
done
[[ -z $(systemctl --user list-units 'bezvpn*' --all --no-legend) ]] || fail "a service is left"
silent 28110 || fail "the page still answers"
say "Everything passed"
