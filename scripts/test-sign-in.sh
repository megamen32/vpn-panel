#!/bin/bash
# Installs the packed Linux client without a subscription and signs in with the
# button of its page: on the real site, in a real Chrome.
# Usage (a disposable computer, `sudo` without a password):
#   test-sign-in.sh ARCHIVE PANEL FOLDER    (pictures of the pages come to FOLDER)
set -euo pipefail
export LC_ALL=C.UTF-8 XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"
bezvpn="$HOME/.local/bin/bezvpn" mine=/usr/local/share/ca-certificates/bezvpn-sign-in.crt
[[ ! -e $bezvpn ]] || { echo "BezVPN is already installed here" >&2; exit 2; }
panel=$(realpath "$2"); mkdir -p "$3"; folder=$(realpath "$3")
cleanup() {
  code=$?
  if [[ -x $bezvpn ]]; then "$bezvpn" remove --settings || true; fi
  sudo rm -f "$mine"; sudo update-ca-certificates > /dev/null 2>&1 || true
  rm -rf "$folder/chrome" "$folder/package" "$folder/site.key"
  exit "$code"
}
trap cleanup EXIT

openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=vpn.localhost" -addext "subjectAltName=DNS:vpn.localhost" \
  -addext "extendedKeyUsage=serverAuth" -keyout "$folder/site.key" -out "$folder/site.pem" 2> /dev/null
sudo cp "$folder/site.pem" "$mine"; sudo update-ca-certificates > /dev/null
mkdir "$folder/package"; tar --extract --gzip --file "$1" --directory "$folder/package"
"$folder"/package/BezVPN-*/setup
for _ in $(seq 50); do curl --silent --fail --noproxy '*' --output /dev/null http://127.0.0.1:28110/ && break; sleep 0.2; done
pg_virtualenv node "$(dirname "$0")/fixtures/sign-in.mjs" "$panel" "$folder" "${CHROME:-google-chrome}"
