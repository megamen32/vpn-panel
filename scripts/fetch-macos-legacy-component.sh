#!/bin/bash
# REMOVE_AFTER(2027-06-30): signed update component for 1.5.x readers.
# Used for release parts (and signed update fixtures), never for building or
# installing a macOS package. DESTINATION must be an existing staging folder.
set -euo pipefail
case ${1:-} in macos-arm64|macos-x64) ;; *) exit 64 ;; esac
pins="$(dirname "$0")/desktop/dependencies.json"
pin=$(node -e '
const [file, arch] = process.argv.slice(1);
const {url, sha256} = JSON.parse(require("fs").readFileSync(file, "utf8")).macos[arch].singbox;
console.log(url, sha256);
' "$pins" "${1#macos-}")
read -r url sha <<< "$pin"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
curl -q --silent --show-error --fail --location --retry 3 --connect-timeout 10 --max-time 180 \
  "$url" --output "$work/legacy.tar.gz"
printf '%s  %s\n' "$sha" "$work/legacy.tar.gz" | shasum -a 256 -c -
asset=${url##*/}
tar -xOzf "$work/legacy.tar.gz" "${asset%.tar.gz}/sing-box" > "$work/sing-box"
test -s "$work/sing-box"
install -m 755 "$work/sing-box" "$2/sing-box"
