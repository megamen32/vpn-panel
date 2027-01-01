#!/bin/sh
# Builds the shared Rust gateway and one pinned Xray.
# Usage: deploy/nanokvm/build.sh [--board nanokvm|raspberry-pi] [output folder]
set -eu
root=$(cd "$(dirname "$0")/../.." && pwd)
board=nanokvm
if [ "${1:-}" = --board ]; then
  [ "$#" -ge 2 ] || { echo "Missing board after --board" >&2; exit 2; }
  board=$2
  shift 2
fi
[ "$#" -le 1 ] || { echo "Expected at most one output folder" >&2; exit 2; }
out=${1:-$root/release/$board}
xray=26.12.22
# SHA-256 digests published for these assets in the pinned Xray release.
case "$board" in
  nanokvm)
    target=riscv64gc-unknown-linux-musl
    asset=Xray-linux-riscv64.zip
    engine_sha=76ad57b5226476d5fd03f93fdd0dc48d7cf789e8bbb856f7030074e601b845ff ;;
  raspberry-pi)
    target=aarch64-unknown-linux-musl
    asset=Xray-linux-arm64-v8a.zip
    engine_sha=8285bb6947cd549abdee391ec022860bdf1230a410b4fc57bd2ecbedbe9c4bd6 ;;
  *) echo "Unsupported gateway board: $board" >&2; exit 2 ;;
esac
crate=$root/rust/bez-gateway

RUSTFLAGS="-C target-feature=+crt-static -C linker=rust-lld -C link-self-contained=yes" \
  cargo build --locked --release --target "$target" --manifest-path "$crate/Cargo.toml"
version=$(sed -n 's/^version = "\(.*\)"/\1/p' "$crate/Cargo.toml" | head -1)
name=bezvpn-$board-$version
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
curl -fsSL -o "$work/xray.zip" \
  "https://github.com/XTLS/Xray-core/releases/download/v$xray/$asset"
echo "$engine_sha  $work/xray.zip" | sha256sum -c - >/dev/null
mkdir -p "$work/$name" "$out"
unzip -q "$work/xray.zip" xray LICENSE -d "$work/$name"
mv "$work/$name/LICENSE" "$work/$name/LICENSE.xray"
cp "${CARGO_TARGET_DIR:-$crate/target}/$target/release/bez-gateway" "$root/deploy/nanokvm/README.md" "$work/$name/"
chmod 755 "$work/$name/bez-gateway" "$work/$name/xray"
stage=$(mktemp -d "$out/.package.XXXXXX")
trap 'rm -rf "$work" "$stage"' EXIT
tar -C "$work" --owner=0 --group=0 --numeric-owner --sort=name --mtime="@${SOURCE_DATE_EPOCH:-0}" \
  -cf "$stage/$name.tar" "$name"
gzip -9n "$stage/$name.tar"
(cd "$stage" && sha256sum "$name.tar.gz" > "$name.tar.gz.sha256")
mv -f "$stage/$name.tar.gz" "$stage/$name.tar.gz.sha256" "$out/"
cat "$out/$name.tar.gz.sha256"
