#!/bin/bash
# Two versions of the Mac client for the check of updates: a package with an old
# one and the files of a new one, both trusting a key made here. Nothing of it is
# for people: the check before a release refuses such a build.
# Usage: build-macos-test-update.sh PLATFORM NEW_DIR [1.5.2]   (clean commit, `npm run build` done)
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
runtime=$(find "$out/packages" -type f -path '*/payload/Library/Application Support/BezVPN/runtime/runtime-manifest.json' -print -quit)
if [[ -z "$runtime" ]]; then
  printf 'macOS package did not stage its native runtime for %s under %s\n' "$platform" "$out/packages" >&2
  exit 1
fi
work=${runtime%%/payload/*}
runtime=${runtime%/runtime-manifest.json}
printf '%s\n' "$platform" > "$out/platform"

# The compatibility component remains in signed update lists, but is sourced
# only from the actual old package in this migration test. New native packages
# do not contain it.
extract_legacy_component() {
  local package=$1 expanded component
  expanded=$(mktemp -d "$out/old-package.XXXXXX")
  pkgutil --expand-full "$package" "$expanded"
  component=$(find "$expanded" -type f -path '*/BezVPN/runtime/sing-box' -print -quit)
  [[ -n "$component" ]] || { echo "old package has no signed sing-box component" >&2; exit 1; }
  printf '%s\n' "$component"
}

# REMOVE_AFTER(2027-06-30): exercise the updater that shipped with 1.5.2.
if [[ ${3:-} == 1.5.2 ]]; then
  git -C "$source" rev-parse --quiet --verify v1.5.2^{commit} >/dev/null ||
    git -C "$source" fetch --quiet --depth 1 origin tag v1.5.2
  earlier=$(git -C "$source" rev-parse v1.5.2^{commit})
  old_source=$out/source-1.5
  git -C "$source" worktree add --quiet --detach "$old_source" "$earlier"
  trap 'git -C "$source" worktree remove --force "$old_source"' EXIT
  (cd "$old_source" && npm ci && npm run build)
  node "$old_source/scripts/build-desktop-installers.mjs" --platform "$platform" --out "$out/packages-1.5" --commit "$earlier"
  cp "$out"/packages-1.5/1.5.2/*.pkg "$out/old.pkg"
  compat=$(extract_legacy_component "$out/old.pkg")
  mkdir "$out/new"
  for name in bezvpn bezvpn-tray bezvpn-engine bezvpn-dns xray geoip.dat geosite.dat bezvpn-setup; do
    cp "$runtime/$name" "$out/new/"
  done
  cp "$compat" "$out/new/sing-box"
  printf '%s\n' "$earlier" > "$out/commit"
  printf '%s\n' "$commit" > "$out/next-commit"
  node --input-type=module -e 'console.log((await import(process.argv[1])).BEZ_CLIENT_VERSION)' \
    "$source/dist/bez-version.js" > "$out/next-version"
  exit 0
fi

cp "$out"/packages/*/*.pkg "$out/old.pkg"
compat=$(extract_legacy_component "$out/old.pkg")
MACOSX_DEPLOYMENT_TARGET=12.0 BEZ_RELEASE_VERSION=99.0.0 BEZ_SOURCE_COMMIT=$next \
  cargo build --locked --quiet --release -p bez-agent --target "$target" --target-dir "$work/cargo"
mkdir "$out/new"
for name in xray geoip.dat geosite.dat bezvpn-setup; do
  cp "$runtime/$name" "$out/new/"
done
cp "$compat" "$out/new/sing-box"
for name in bezvpn bezvpn-tray bezvpn-engine bezvpn-dns; do cp "$work/cargo/$target/release/$name" "$out/new/"; done
# The system part of the new version is another one too.
echo "# the next version" >> "$out/new/bezvpn-setup"
printf '%s\n' "$commit" > "$out/commit"
