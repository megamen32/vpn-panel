#!/bin/bash
# Installs the packed Mac client as a person does, on a machine that nobody works
# on, and looks whether it signed in by the name of its file and works.
# Protects: no password but the installer's own, no window of ours, the account and
# the settings survive another package, off gives the earlier proxy back.
# Usage: test-macos-package.sh PACKAGE. Needs sudo without a password and node.
set -euo pipefail
export LC_ALL=en_US.UTF-8
package=$1
. "$(dirname "$0")/fixtures/mac-computer.sh"

start_site "$package"
if [[ -n $(find "$work/expanded" -iname '*sing-box*' -print -quit) ]]; then
  fail "the native Mac package contains a legacy sing-box component"
fi
# Search executable setup scripts, not native binaries that recognize old state.
if find "$work/expanded" -type f \( -name postinstall -o -name bezvpn-setup \) \
  -exec grep -El 'sing-box|singbox' {} + | grep .; then
  fail "the installer or repair script refers to sing-box"
fi
no_legacy() {
  [[ -z $(sudo find "$system" "$state" -iname '*sing-box*' -print -quit) ]] ||
    fail "the installer or repair installed sing-box"
}

say "A downloaded file signs in by itself"
before=$(system_proxy)
sudo mkdir -p /Applications/Bez.app/Contents
echo com.bezrabotnyi.bez.setup | sudo tee /Applications/Bez.app/Contents/Info.plist >/dev/null
mkdir -p "$HOME/Downloads"
downloaded="$HOME/Downloads/BezVPN-$code (1).pkg"
cp "$package" "$downloaded"
# What a package before 1.5.0 leaves behind.
for old in runtime/python/bin/python3 runtime/network-services runtime/bez-network-control bez-network-control smart-dns-preferences; do
  sudo mkdir -p "$(dirname "$system/$old")"
  sudo touch "$system/$old"
done
install_package "$downloaded"
no_legacy
if [[ -n $(sudo find "$system" \( -iname '*python*' -o -name '*network-services*' -o -name '*network-control*' -o -name 'smart-dns-preferences' \) -print) ]]; then fail "an old program stays"; fi
soon 20 page / || fail "the page does not answer"
grep -q "$token" "$state/native-client.json" || fail "the client did not sign in: $(cat "$state/invitation-problem" 2>/dev/null)"
"$bez" status || fail "no status"
"$HOME/.local/bin/bez" status >/dev/null || fail "the command of 1.4 does not work"
[[ ! -e /Applications/Bez.app && -x /Applications/BezVPN.app/Contents/MacOS/BezVPN ]] || fail "the application is not where it should be"
sudo -k -n /Library/PrivilegedHelperTools/com.bezrabotnyi.bezvpn check || fail "the root part is not ready"

say "It connects"
"$bez" connection local --unverified || fail "local"
through_proxy || fail "no page opens through the client"
"$bez" connection global --unverified || fail "the system proxy does not turn on"
system_proxy | grep -q 10809 || fail "the system proxy is not ours: $(system_proxy)"
if sudo -k -n /Library/PrivilegedHelperTools/com.bezrabotnyi.bezvpn vpn-on; then
  fail "a clean install can start the legacy tunnel without any migration"
fi
pkill -9 -f "$state/bin/xray" || fail "there is no engine to kill"
soon 30 through_proxy || fail "the engine did not return"

say "Repair does not run (even for version checks) or replace a retained legacy file"
legacy="$system/sing-box"
sentinel="$work/legacy-probe"
printf '#!/bin/sh\ntouch "%s"\nexit 99\n' "$sentinel" > "$work/legacy"
sudo install -o root -g wheel -m 755 "$work/legacy" "$legacy"
sudo rm "$system/native-xray-policy.json"
sudo /bin/bash "$system/runtime/bezvpn-setup" || fail "root repair"
[[ -s $system/native-xray-policy.json ]] || fail "the repair did not run"
[[ ! -e $sentinel ]] && cmp -s "$work/legacy" "$legacy" || fail "repair invoked or replaced the legacy component"
sudo rm "$legacy"
no_legacy

say "Another package keeps the account and the settings"
printf 'mode=all\n' > "$state/state"
install_package "$package"
no_legacy
soon 20 page / || fail "the page does not answer after the second package"
grep -q "$token" "$state/native-client.json" || fail "the account is lost"
grep -q 'mode=all' "$state/state" || fail "the settings are lost"
soon 20 through_proxy || fail "the connection is lost"

say "The application opens the page"
/Applications/BezVPN.app/Contents/MacOS/BezVPN || fail "the application"

say "One network can be set by hand and gets its own settings back"
networks() { "$bez" network-services; }
main_network() { networks | node -e 'const rows = JSON.parse(require("fs").readFileSync(0)).services; console.log(String(rows.find(row => row.primary)[process.argv[1]]))' "$1"; }
change() { "$bez" network-services "{\"id\":\"$(main_network id)\",$1}" >/dev/null || fail "the network does not take: $1"; }
"$bez" off || fail "off before the settings by hand"
[[ $(main_network canProxy) == true && $(main_network canDns) == true ]] || fail "no network to change: $(networks)"
own_dns=$(main_network dns)
change '"action":"proxy","mode":"socks"'
[[ $(main_network proxies) == *10808* ]] || fail "the proxy by hand is not there: $(networks)"
change '"action":"proxy","mode":"off"'
change '"action":"proxy","mode":"http"'
[[ -s $state/service-proxies.plist ]] || fail "the earlier proxy of the network is not kept"
change '"action":"dns","mode":"custom","addresses":["1.1.1.1","8.8.8.8"]'
[[ $(main_network dns) == 1.1.1.1,8.8.8.8 ]] || fail "the DNS by hand is not there: $(networks)"
change '"action":"dns","mode":"auto"'
[[ -z $(main_network dns) ]] || fail "the network does not decide about DNS again: $(networks)"
health() { "$bez" smart-dns-health set "{\"grace\":$1}" >/dev/null || fail "the check of Smart DNS does not take its settings"; }
# The first check begins with this pause, so it is long enough to be seen.
health 10
change '"action":"dns","mode":"smart"'
[[ $(main_network dns):$(main_network dnsPort) == 127.0.0.1:28153 ]] || fail "Smart DNS is not there: $(networks)"
# A check asks for up to a minute. Meanwhile Smart DNS can be turned off: its lock is free.
check_label=system/com.bezrabotnyi.bezvpn-smart-dns.health
check_runs() { sudo launchctl print "$check_label" | grep -q 'state = running'; }
lock_is_free() { sudo /usr/bin/perl -e 'use Fcntl ":flock"; open(my $lock, "+<", shift) or exit 1; exit(flock($lock, LOCK_EX | LOCK_NB) ? 0 : 1)' "$system/smart-dns.lock"; }
free_during_check() { sudo launchctl kickstart "$check_label" 2>/dev/null || true; sleep 2; check_runs && lock_is_free && check_runs; }
soon 15 free_during_check || fail "a check of Smart DNS keeps its lock"
health 2
say "Smart DNS accepts AD/CD, with or without EDNS"
python3 "$(dirname "$0")/test-macos-dns-wire.py" 28153 || fail "Smart DNS does not answer as it should"
change '"action":"dns","mode":"restore"'
[[ -z $(main_network dns) ]] || fail "Smart DNS does not go away: $(networks)"
[[ -z $own_dns ]] || change "\"action\":\"dns\",\"mode\":\"custom\",\"addresses\":[\"${own_dns//,/\",\"}\"]"
"$bez" off || fail "off after the settings by hand"
[[ ! -e $state/service-proxies.plist && $(system_proxy) == "$before" ]] || fail "the proxy by hand stays: $(system_proxy)"
"$bez" connection global --unverified || fail "the system proxy after the settings by hand"

say "When Smart DNS breaks, the VPN takes over"
"$bez" connection smart-dns --unverified || fail "Smart DNS for the whole computer"
# What a connection that passed its check leaves; servers are not reachable here.
node -e 'require("fs").writeFileSync(process.argv[1], JSON.stringify({schema: "bez.connection-check.v1", mode: "smart-dns", previous: "local", sinceUnixMs: Date.now(), status: "confirmed"}))' "$state/connection-check.json"
sudo launchctl bootout system/com.bezrabotnyi.bezvpn-smart-dns || fail "there is no Smart DNS to break"
gave_up() { sudo launchctl kickstart "$check_label" 2>/dev/null || true; [[ -e $system/smart-dns-gave-up ]]; }
soon 60 gave_up || fail "the check did not turn the broken Smart DNS off"
chose_vpn() { grep -q '"mode":"vpn"' "$state/connection-check.json"; }
soon 90 chose_vpn || fail "the client did not go to the VPN: $(cat "$state/connection-check.json")"
native_vpn() { "$bez" vpn status | grep -q 'enabled (native Xray, utun'; }
soon 30 native_vpn || fail "the whole-device VPN is not using native Xray: $("$bez" vpn status)"

say "Off gives the earlier proxy back"
"$bez" off || fail "off"
[[ $(system_proxy) == "$before" ]] || fail "another proxy stays: $(system_proxy)"

say "A client of 1.3 becomes the new one by its own button"
# Only its settings and its command are here, as that client has left them.
uid=$(id -u)
for label in bezvpn-auto-update bezvpn-tray bezvpn-web bezvpn; do launchctl bootout "gui/$uid/com.bezrabotnyi.$label" 2>/dev/null || true; done
sudo rm -rf "$system" /Applications/BezVPN.app
rm -rf "$state/native-client.json" "$state/runtime" "$HOME/.local/lib/bez-rust" "$bez" "$HOME/.local/bin/bez"
printf 'mode=all\n' > "$state/state"
version=$(node -p 'JSON.parse(require("fs").readFileSync(process.argv[1])).version' "$runtime/runtime-manifest.json")
sed -e "s|__BEZ_VERSION__|$version|" -e "s|__BEZ_SITE__|https://$host|" -e "s|__BEZ_PERSONAL_TOKEN__|$token|" \
  "$(dirname "$0")/../rust/bez-panel-server/src/transition/bez.sh" > "$HOME/.local/bin/bez"
chmod 700 "$HOME/.local/bin/bez"
# That client holds its lock meanwhile, as here.
/usr/bin/perl -e 'use Fcntl; $^F = 9; open(my $lock, "+>", shift) or die; flock($lock, 2) or die; $ENV{BEZ_RUNTIME_LOCK_FD} = fileno($lock); system(@ARGV) == 0 or exit 1' \
  "$state/runtime.lock" "$HOME/.local/bin/bez" update || fail "the earlier client did not update"
soon 20 page / || fail "the page does not answer after the earlier client"
grep -q "$token" "$state/native-client.json" || fail "the account of the earlier client is lost"
grep -q 'mode=all' "$state/state" || fail "the settings of the earlier client are lost"
"$bez" connection local --unverified || fail "the updated client does not connect"
soon 10 through_proxy || fail "no page opens through the updated client"
"$bez" off || fail "off after the update"

say "Everything passed"
