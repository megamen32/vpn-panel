#!/bin/bash
# Three versions of the Linux client for the tests of updates: the archive of an
# old one, a new one to sign, and the archive of the published 1.5.2 in 1.5/,
# all trusting a key made here. Nothing of it is
# for people: the check before a release refuses such a build.
# Usage: build-test-update.sh ENGINE_DIR OUT_DIR
set -euo pipefail
export LC_ALL=C.UTF-8
engine=$(realpath "$1") out=$2
source=$(cd "$(dirname "$0")/.." && pwd)
mkdir -p "$out"; out=$(realpath "$out")
target=${CARGO_TARGET_DIR:-$source/rust/bez-autoheal/target}
case $(uname -m) in aarch64) platform=linux-arm64 ;; *) platform=linux-x64 ;; esac
cd "$source/rust/bez-autoheal"
cargo build --locked --quiet -p bez-release --bin bez-release-sign
sign=$out/sign; cp "$target/debug/bez-release-sign" "$sign"
rm -f "$out"/*.key; key=$("$sign" key "$out/release.key"); "$sign" key "$out/stranger.key" > /dev/null
export BEZ_TEST_RELEASE_KEY=$key
build() {
  local version=$1 commit=$2 folder=$out/$3 from=${4:-$source}
  BEZ_RELEASE_VERSION=$version BEZ_SOURCE_COMMIT=$commit cargo build --locked --quiet --manifest-path "$from/rust/bez-autoheal/Cargo.toml" --target-dir "$target" -p bez-agent
  mkdir -p "$folder"
  for name in bezvpn bezvpn-tray bezvpn-engine bezvpn-dns; do strip -o "$folder/$name" "$target/debug/$name"; done
  python3 -I - "$folder" "$version" "$commit" "$platform" <<'PY'
import hashlib, json, pathlib, sys
folder, version, commit, platform = pathlib.Path(sys.argv[1]), *sys.argv[2:]
files = {name: (folder / file).read_bytes() for name, file in {"bez": "bezvpn", "bez-tray": "bezvpn-tray", "bez-native-xray": "bezvpn-engine", "bez-native-dns": "bezvpn-dns"}.items()}
artifacts = {name: {"sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data)} for name, data in files.items()}
(folder / "runtime-manifest.json").write_text(json.dumps({"schema": "bez.runtime.v1", "version": version, "sourceCommit": commit, "platform": platform, "artifacts": artifacts}))
PY
}
old=$(printf '1%.0s' {1..40}) new=$(printf '2%.0s' {1..40})
build 0.9.1 "$old" old
"$source/scripts/pack-linux-client.sh" "$out/old" "$engine" "$out" > /dev/null
build 0.9.2 "$new" new
cp "$engine"/{xray,sing-box,geoip.dat,geosite.dat} "$out/new/"
# The same engine with another sum: bytes after the end of a program do nothing.
echo new >> "$out/new/xray"
# REMOVE_AFTER(2027-06-30): nobody updates from 1.5 any more.
git -C "$source" rev-parse --quiet --verify v1.5.2^{commit} > /dev/null || git -C "$source" fetch --quiet --depth 1 origin tag v1.5.2
mkdir -p "$out/source-1.5"; git -C "$source" archive v1.5.2 | tar --extract --directory "$out/source-1.5"
build 0.9.1 "$(printf '5%.0s' {1..40})" 1.5/client "$out/source-1.5"
# With the engines it came with: the Xray of today does not take its settings.
fetch() { # NAME FILE
  local pin; pin=$(node -p 'const pin = JSON.parse(require("fs").readFileSync(process.argv[1])).linux[process.argv[2]][process.argv[3]]; pin.sha256 + " " + pin.url' "$out/source-1.5/scripts/desktop/dependencies.json" "${platform#linux-}" "$1")
  curl --fail --silent --show-error --location --retry 2 --output "$2" "${pin#* }"
  echo "${pin%% *}  $2" | sha256sum --check --quiet
}
mkdir -p "$out/1.5/engine"
fetch xray "$out/xray.zip"; unzip -q -o "$out/xray.zip" xray geoip.dat geosite.dat -d "$out/1.5/engine"
fetch singbox "$out/sing-box.tar.gz"; tar --extract --gzip --strip-components 1 --wildcards --directory "$out/1.5/engine" --file "$out/sing-box.tar.gz" '*/sing-box'
rm -r "$out/source-1.5" "$out/xray.zip" "$out/sing-box.tar.gz"
printf '%s\n' "$platform" > "$out/platform"
chmod -R a+rX "$out"
