# The Mac that the checks of the package use, sourced by them: a disposable one
# where nobody works, with `sudo` without a password and with node.
host=vpn.example.com
code=ABCD-EFGH-JKMN-PQRS
token=DEMO-abcdefghijklmnopqrstuvwxyzABCDEFGHIJKL
work=$(mktemp -d)
state="$HOME/Library/Application Support/BezVPN"
system="/Library/Application Support/BezVPN"
bez="$HOME/.local/bin/bezvpn"
[[ ! -e $state && ! -e $bez && ! -e $system ]] || { echo "BezVPN is already installed here" >&2; exit 2; }

say() { printf '\n== %s\n' "$*"; }
fail() {
  echo "FAILED: $*" >&2
  tail -n 40 "$HOME"/Library/Logs/BezVPN*.log >&2 2>/dev/null || true
  # What our own scripts said during the installation, then the end of the log.
  grep -a "$(date +%Y-%m-%d)" /var/log/install.log | grep -aE 'package_script_service|install_monitor|(pre|post)install' | tail -n 60 >&2 || true
  grep -a "$(date +%Y-%m-%d)" /var/log/install.log | tail -n 60 >&2 || true
  ls -la "$state" "$system" "$system/runtime" >&2 || true
  exit 1
}
set -o errtrace
trap 'fail "line $LINENO: $BASH_COMMAND"' ERR
soon() { local end=$((SECONDS + $1)); shift; until "$@" >/dev/null 2>&1; do ((SECONDS < end)) || return 1; sleep 0.3; done; }
page() { curl -q --silent --show-error --fail --noproxy '*' --max-time 5 "http://127.0.0.1:28110$1"; }
through_proxy() { [[ $(curl -q --silent --max-time 10 --proxy http://127.0.0.1:10809 --output /dev/null --write-out '%{http_code}' https://www.gstatic.com/generate_204) == 204 ]]; }
# Only the proxies in use: a Mac that never had one names none, not even as off.
system_proxy() {
  scutil --proxy | awk '$1 ~ /(Enable|Proxy|Port|URLString)$/ { value[$1] = $3 }
    END { for (name in value) { kind = name; sub(/(Enable|Proxy|Port|URLString)$/, "", kind); if (value[kind "Enable"] == 1) print name, value[name] } }' | sort
}
install_package() { sudo installer -verboseR -pkg "$1" -target / || fail "the package does not install"; }

# The site of the package, only on this computer.
start_site() { # PACKAGE [FOLDER with published versions]
  local package=$1
  openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=$host" -addext "subjectAltName=DNS:$host" \
    -addext "extendedKeyUsage=serverAuth" -keyout "$work/site.key" -out "$work/site.pem" 2>/dev/null
  sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain "$work/site.pem"
  pkgutil --expand-full "$package" "$work/expanded"
  runtime=$(find "$work/expanded" -type d -path '*BezVPN/runtime' | head -n 1)
  [[ -f $runtime/runtime-manifest.json ]] || fail "no client in the package"
  if [[ -n $(find "$work/expanded" \( -iname '*python*' -o -name '._*' \) -print | head -n 1) ]]; then fail "something old is still in the package"; fi
  if [[ -n $(find "$work/expanded" -iname '*sing-box*' -print | head -n 1) ]] ||
     grep -R -a -Eiq 'sing-box|singbox' "$work/expanded"; then
    fail "the native Mac package contains a legacy sing-box component or command"
  fi
  node -e 'require("fs").writeFileSync(process.argv[1], JSON.stringify(Object.fromEntries(process.argv.slice(2).map(pair => pair.split("=")))))' "$work/site.json" \
    "hostname=$host" "code=${code//-/}" "token=$token" "runtime=$runtime" "package=$package" "audit=$work/audit" "ready=$work/ready" "cert=$work/site.pem" "key=$work/site.key" ${2:+"releases=$2"}
  echo "127.0.0.1 $host" | sudo tee -a /etc/hosts >/dev/null
  sudo "$(command -v node)" "$(dirname "$0")/fixtures/installer-site.mjs" "$work/site.json" > "$work/site.log" 2>&1 &
  soon 15 test -s "$work/ready" || { cat "$work/site.log" >&2; fail "the site does not start"; }
}
