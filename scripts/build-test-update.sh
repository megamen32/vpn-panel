#!/bin/bash
# Two versions of the Linux client for the test of updates: the archive of an
# old one and a signed new one, both trusting a key made here. Nothing of it is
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
  local version=$1 commit=$2 folder=$out/$3
  BEZ_RELEASE_VERSION=$version BEZ_SOURCE_COMMIT=$commit cargo build --locked --quiet -p bez-agent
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
printf '%s\n' "$platform" > "$out/platform"
chmod -R a+rX "$out"
