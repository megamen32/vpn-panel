#!/bin/bash
# Installs the packed Mac client as a person does, on a machine that nobody works
# on, and looks whether it signed in by the name of its file and works.
# Protects: no password but the installer's own, no window of ours, the account and
# the settings survive another package, off gives the earlier proxy back.
# Usage: test-macos-package.sh PACKAGE. Needs sudo without a password and node.
set -euo pipefail
export LC_ALL=en_US.UTF-8
package=$1
host=vpn.example.com
code=ABCD-EFGH-JKMN-PQRS
token=DEMO-abcdefghijklmnopqrstuvwxyzABCDEFGHIJKL
work=$(mktemp -d)
state="$HOME/Library/Application Support/BezVPN"
system="/Library/Application Support/BezVPN"
bez="$HOME/.local/bin/bez"
[[ ! -e $state && ! -e $bez && ! -e $system ]] || { echo "BezVPN is already installed here" >&2; exit 2; }

say() { printf '\n== %s\n' "$*"; }
fail() {
  echo "FAILED: $*" >&2
  tail -n 40 "$HOME"/Library/Logs/BezVPN*.log 2>/dev/null >&2 || true
  grep -a "$(date +%Y-%m-%d)" /var/log/install.log | tail -n 60 >&2 || true
  ls -la "$state" "$system" "$system/runtime" >&2 || true
  exit 1
}
trap 'fail "line $LINENO: $BASH_COMMAND"' ERR
soon() { local end=$((SECONDS + $1)); shift; until "$@" >/dev/null 2>&1; do ((SECONDS < end)) || return 1; sleep 0.3; done; }
page() { curl -q --silent --show-error --fail --noproxy '*' --max-time 5 "http://127.0.0.1:28110$1"; }
through_proxy() { [[ $(curl -q --silent --max-time 10 --proxy http://127.0.0.1:10809 --output /dev/null --write-out '%{http_code}' https://www.gstatic.com/generate_204) == 204 ]]; }
system_proxy() { scutil --proxy | grep -E 'Enable|Proxy|Port' | sort; }
install_package() { sudo installer -verboseR -pkg "$1" -target / || fail "the package does not install"; }

say "The site of the package"
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=$host" -addext "subjectAltName=DNS:$host" \
  -addext "extendedKeyUsage=serverAuth" -keyout "$work/site.key" -out "$work/site.pem" 2>/dev/null
sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain "$work/site.pem"
pkgutil --expand-full "$package" "$work/expanded"
runtime=$(find "$work/expanded" -type d -path '*BezVPN/runtime' | head -n 1)
[[ -f $runtime/runtime-manifest.json ]] || fail "no client in the package"
if [[ -n $(find "$work/expanded" \( -iname '*python*' -o -name '._*' \) -print | head -n 1) ]]; then fail "something old is still in the package"; fi
node -e 'require("fs").writeFileSync(process.argv[1], JSON.stringify(Object.fromEntries(process.argv.slice(2).map(pair => pair.split("=")))))' "$work/site.json" \
  "hostname=$host" "code=${code//-/}" "token=$token" "runtime=$runtime" "audit=$work/audit" "ready=$work/ready" "cert=$work/site.pem" "key=$work/site.key"
echo "127.0.0.1 $host" | sudo tee -a /etc/hosts >/dev/null
sudo "$(command -v node)" "$(dirname "$0")/fixtures/installer-site.mjs" "$work/site.json" > "$work/site.log" 2>&1 &
soon 15 test -s "$work/ready" || { cat "$work/site.log" >&2; fail "the site does not start"; }

say "A downloaded file signs in by itself"
before=$(system_proxy)
sudo mkdir -p /Applications/Bez.app/Contents
echo com.bezrabotnyi.bez.setup | sudo tee /Applications/Bez.app/Contents/Info.plist >/dev/null
mkdir -p "$HOME/Downloads"
downloaded="$HOME/Downloads/BezVPN-$code (1).pkg"
cp "$package" "$downloaded"
install_package "$downloaded"
soon 20 page / || fail "the page does not answer"
grep -q "$token" "$state/native-client.json" || fail "the client did not sign in: $(cat "$state/invitation-problem" 2>/dev/null)"
"$bez" status || fail "no status"
[[ ! -e /Applications/Bez.app && -x /Applications/BezVPN.app/Contents/MacOS/BezVPN ]] || fail "the application is not where it should be"
sudo -k -n /Library/PrivilegedHelperTools/com.bezrabotnyi.bez check || fail "the root part is not ready"

say "It connects"
"$bez" connection local --unverified || fail "local"
through_proxy || fail "no page opens through the client"
"$bez" connection global --unverified || fail "the system proxy does not turn on"
system_proxy | grep -q 10809 || fail "the system proxy is not ours: $(system_proxy)"
pkill -9 -f "$state/bin/xray" || fail "there is no engine to kill"
soon 30 through_proxy || fail "the engine did not return"

say "Another package keeps the account and the settings"
printf 'mode=all\n' > "$state/state"
install_package "$package"
soon 20 page / || fail "the page does not answer after the second package"
grep -q "$token" "$state/native-client.json" || fail "the account is lost"
grep -q 'mode=all' "$state/state" || fail "the settings are lost"
soon 20 through_proxy || fail "the connection is lost"

say "The application opens the page"
/Applications/BezVPN.app/Contents/MacOS/BezVPN || fail "the application"

say "Off gives the earlier proxy back"
"$bez" off || fail "off"
[[ $(system_proxy) == "$before" ]] || fail "another proxy stays: $(system_proxy)"

say "Everything passed"
