#!/bin/bash
# Two versions of the Mac client for the check of updates: a package with an old
# one and the files of a new one, both trusting a key made here. Nothing of it is
# for people: the check before a release refuses such a build.
# Usage: build-macos-test-update.sh PLATFORM NEW_DIR   (a clean commit, `npm run build` done)
set -euo pipefail
source=$(cd "$(dirname "$0")/.." && pwd)
platform=$1
case $platform in macos-arm64) target=aarch64-apple-darwin ;; macos-x64) target=x86_64-apple-darwin ;; *) exit 64 ;; esac
mkdir "$2"; out=$(cd "$2" && pwd)
commit=$(git -C "$source" rev-parse HEAD) next=$(printf '2%.0s' {1..40})
cd "$source/rust/bez-autoheal"
cargo build --locked --quiet -p bez-release --bin bez-release-sign --target-dir "$out/tools"
sign=$out/sign; cp "$out/tools/debug/bez-release-sign" "$sign"
key=$("$sign" key "$out/release.key"); "$sign" key "$out/stranger.key" >/dev/null
export BEZ_TEST_RELEASE_KEY=$key
node "$source/scripts/build-desktop-installers.mjs" --platform "$platform" --out "$out/packages" --commit "$commit"
cp "$out"/packages/*/*.pkg "$out/old.pkg"
runtime=$(find "$out/packages" -type f -path '*/payload/Library/Application Support/BezVPN/runtime/sing-box' -print -quit)
if [[ -z "$runtime" ]]; then
  printf 'macOS package did not stage sing-box for %s under %s\n' "$platform" "$out/packages" >&2
  exit 1
fi
work=${runtime%%/payload/*}
runtime=${runtime%/sing-box}
MACOSX_DEPLOYMENT_TARGET=12.0 BEZ_RELEASE_VERSION=99.0.0 BEZ_SOURCE_COMMIT=$next \
  cargo build --locked --quiet --release -p bez-agent --target "$target" --target-dir "$work/cargo"
mkdir "$out/new"
for name in xray geoip.dat geosite.dat sing-box bezvpn-setup; do
  cp "$runtime/$name" "$out/new/"
done
for name in bezvpn bezvpn-tray bezvpn-engine bezvpn-dns; do cp "$work/cargo/$target/release/$name" "$out/new/"; done
# The system part of the new version is another one too.
echo "# the next version" >> "$out/new/bezvpn-setup"
printf '%s\n' "$platform" > "$out/platform"
printf '%s\n' "$commit" > "$out/commit"
