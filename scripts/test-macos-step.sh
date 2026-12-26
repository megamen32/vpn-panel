#!/bin/bash
# The published 1.4.4 becomes this version by its own button, on a Mac where
# nothing else of BezVPN ever was.
# Protects: the first step on the way to 1.5.0 asks for no password, starts the
# new programs at once, keeps the account, the settings and the connection, and
# the new version tells the site which one it is, or it would never be given 1.5.0.
# Usage: test-macos-step.sh macos-arm64|macos-x64   (a disposable Mac with sudo
# without a password, node and the Rust toolchain; the commit is checked out)
set -Eeuo pipefail
export LC_ALL=en_US.UTF-8
platform=$1
case $platform in
  macos-arm64) target=aarch64-apple-darwin given=fb51bf42c65d988c87ebaa0a3274c708a6669bbe7ac351000473aa187da0bbae ;;
  macos-x64) target=x86_64-apple-darwin given=1f55429ec73e52d4ec6d819bdefcdd78bd6c099a53af2463d59ba99a9a2035f0 ;;
  *) echo "which Mac?" >&2; exit 64 ;;
esac
source=$(cd "$(dirname "$0")/.." && pwd)
host=vpn.example.com token=token-of-the-step-check
work=$(mktemp -d)
state="$HOME/Library/Application Support/BezVPN"
system="/Library/Application Support/BezVPN"
bez="$HOME/.local/bin/bez"
before=1ab74457f6a24ae40752fe5f4e89ea87deed71a1 commit=$(git -C "$source" rev-parse HEAD)
version=$(sed -n 's/^export const BEZ_CLIENT_VERSION = "\(.*\)";$/\1/p' "$source/src/bez-version.ts")
[[ ! -e $state && ! -e $bez && ! -e $system ]] || { echo "BezVPN is already installed here" >&2; exit 2; }

say() { printf '\n== %s\n' "$*"; }
fail() {
  echo "FAILED: $*" >&2
  tail -n 40 "$HOME"/Library/Logs/BezVPN*.log "$work"/*.log >&2 2>/dev/null || true
  "$bez" auto-update status >&2 2>/dev/null || true
  launchctl list | grep bezrabotnyi >&2 || true
  exit 1
}
trap 'fail "line $LINENO: $BASH_COMMAND"' ERR
soon() { local end=$((SECONDS + $1)); shift; until "$@" >/dev/null 2>&1; do ((SECONDS < end)) || return 1; sleep 0.3; done; }
page() { curl -q --silent --show-error --fail --noproxy '*' --max-time 5 "http://127.0.0.1:28110$1" "${@:2}"; }
page_is() { page /api/v1/state | grep -q "\"sourceCommit\":\"$1\""; }
through_proxy() { [[ $(curl -q --silent --max-time 10 --proxy http://127.0.0.1:10809 --output /dev/null --write-out '%{http_code}' https://www.gstatic.com/generate_204) == 204 ]]; }
settings() { (cd "$state" && shasum -a 256 state endpoint native-client.json); }
press_update() {
  local key; key=$(page /api/v1/session | sed 's/.*"csrfToken":"\([^"]*\)".*/\1/')
  page /api/v1/actions -H "X-Bez-CSRF: $key" -H "Origin: http://127.0.0.1:28110" -H 'Content-Type: application/json' --data '{"action":"upgrade"}' > /dev/null
}
process_of() { launchctl print "gui/$(id -u)/com.bezrabotnyi.$1" | awk '$1 == "pid" { print $3; exit }'; }

say "The published 1.4.4"
curl -q --silent --show-error --fail --location --retry 3 --output "$work/earlier.pkg" "https://github.com/megamen32/vpn-panel/releases/download/v1.4.4/Bez-1.4.4-$platform.pkg"
[[ $(shasum -a 256 "$work/earlier.pkg" | cut -d' ' -f1) == "$given" ]] || fail "this is not the published 1.4.4"
sudo installer -pkg "$work/earlier.pkg" -target / || fail "the package does not install"
runtime=$system/runtime
# The package holds no lists of addresses, a person gets them from the site.
# They come with the engine, the very one that every package is built with.
read -r engine sum < <(node -p 'const {url, sha256} = require(process.argv[1]).macos[process.argv[2]].xray; `${url} ${sha256}`' "$source/scripts/desktop/dependencies.json" "${platform#macos-}")
curl -q --silent --show-error --fail --location --retry 3 --output "$work/engine.zip" "$engine"
[[ $(shasum -a 256 "$work/engine.zip" | cut -d' ' -f1) == "$sum" ]] || fail "this is not the engine of the packages"
unzip -q "$work/engine.zip" geoip.dat geosite.dat -d "$work/lists"

say "This version on the site, with the system part of 1.4.4"
(cd "$source/rust/bez-autoheal" && MACOSX_DEPLOYMENT_TARGET=12.0 BEZ_RELEASE_VERSION=$version BEZ_SOURCE_COMMIT=$commit \
  cargo build --locked --quiet --release -p bez-agent --target "$target" --target-dir "$work/cargo")
folder=$work/channel/$commit; mkdir -p "$folder"
cp "$work/cargo/$target/release/bez" "$work/cargo/$target/release/bez-tray" "$runtime/bez-native-xray" "$runtime/bez-native-dns" "$folder/"
node --input-type=module - "$folder" "$commit" "$version" "$platform" > "$folder/runtime-manifest.json" <<'END'
import {readFileSync} from "node:fs";
import {createHash} from "node:crypto";
const [folder, sourceCommit, version, platform] = process.argv.slice(2);
const artifacts = Object.fromEntries(["bez", "bez-tray", "bez-native-xray", "bez-native-dns"].map(name => {
  const bytes = readFileSync(`${folder}/${name}`);
  return [name, {bytes: bytes.length, sha256: createHash("sha256").update(bytes).digest("hex")}];
}));
console.log(JSON.stringify({schema: "bez.runtime.v1", sourceCommit, version, platform, artifacts}));
END
cp "$folder/runtime-manifest.json" "$work/channel/current.json"
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=$host" -addext "subjectAltName=DNS:$host" \
  -addext "extendedKeyUsage=serverAuth" -keyout "$work/site.key" -out "$work/site.pem" 2>/dev/null
sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain "$work/site.pem"
echo "127.0.0.1 $host" | sudo tee -a /etc/hosts >/dev/null
sudo "$(command -v node)" "$source/scripts/fixtures/step-site.mjs" "$work/site.pem" "$work/site.key" "$token" "$work/channel" "$work/lists" "$work/asked.log" > "$work/site.log" 2>&1 &
from_site() { curl -q --silent --show-error --fail --header "Authorization: Bearer $token" --output "$2" "https://$host/$1"; }
soon 15 from_site "install/bez/runtime/$platform/manifest.json" /dev/null || fail "the site does not start"

say "A person uses 1.4.4"
# Its window asked for the login, and the last steps after that were these.
mkdir -p "$state/bin"; chmod 700 "$state"
cp "$runtime/xray" "$state/bin/"
from_site api/user/client-geo/geoip.dat "$state/bin/geoip.dat"; from_site api/user/client-geo/geosite.dat "$state/bin/geosite.dat"
printf 'mode=all\n' > "$state/state"; printf 'mode=http\n' > "$state/proxy-mode"
printf 'auto-balanced\n' > "$state/endpoint"; printf 'socks=10808\nhttp=10809\n' > "$state/ports"
printf 'enabled=0\n' > "$state/auto-update"
printf '{"schema":"bez.native.client.v1","baseUrl":"https://%s","configToken":"%s","version":"1.4.4"}' "$host" "$token" > "$state/native-client.json"
from_site 'api/user/client-xray-config?mode=all' "$state/config.json"
cp "$state/config.json" "$state/config-base.json"; chmod 600 "$state"/*.json
# Its engine is a service of its own, described like this.
service=com.bezrabotnyi.bez
node -e 'const [Label, engine, config, log] = process.argv.slice(1); console.log(JSON.stringify({Label, ProgramArguments: [engine, "run", "-config", config], RunAtLoad: true, KeepAlive: true, StandardOutPath: log, StandardErrorPath: log}))' \
  "$service" "$state/bin/xray" "$state/config.json" "$HOME/Library/Logs/BezVPN.log" > "$work/engine.json"
mkdir -p "$HOME/Library/LaunchAgents" "$HOME/Library/Logs"
plutil -convert xml1 -o "$HOME/Library/LaunchAgents/$service.plist" "$work/engine.json"
"$runtime/bez" runtime bootstrap "$runtime" || fail "1.4.4 does not set itself up"
soon 30 page_is "$before" || fail "this page is not the one of 1.4.4"
"$bez" connection local || fail "1.4.4 does not connect"
soon 40 through_proxy || fail "no page opens through 1.4.4"
kept=$(settings) old_page=$(process_of bez-web) old_tray=$(process_of bez-tray)
[[ $old_page && $old_tray ]] || fail "1.4.4 does not run as a service"

say "The person presses «Обновить»"
press_update || fail "the button does not work"
soon 120 page_is "$commit" || fail "the page is still the one of 1.4.4"
[[ $("$bez" runtime identity --json) == *"$commit"* ]] || fail "the command is still the one of 1.4.4"
# Not only the files: the programs that run now are the new ones.
restarted() { local now; now=$(process_of "$1"); [[ $now && $now != "$2" ]]; }
soon 30 restarted bez-web "$old_page" || fail "the page of 1.4.4 still runs"
soon 30 restarted bez-tray "$old_tray" || fail "the tray of 1.4.4 still runs"
[[ $(readlink "$HOME/.local/lib/bez-rust/current") == *"$commit"* ]] || fail "the services lead to 1.4.4"
soon 40 through_proxy || fail "the connection is lost"
[[ $(settings) == "$kept" ]] || fail "the settings changed"

say "The next version is asked for by name"
"$bez" upgrade || fail "the new version cannot ask for the next one"
grep -qF "manifest.json?from=$version" "$work/asked.log" || fail "the site is not told that $version asks: $(tail -n 3 "$work/asked.log")"

say "Everything passed"
