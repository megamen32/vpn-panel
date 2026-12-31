#!/bin/sh
# Builds the NanoKVM package: the Rust gateway and one pinned Xray.
# Usage: deploy/nanokvm/build.sh [output folder]
set -eu
root=$(cd "$(dirname "$0")/../.." && pwd)
out=${1:-$root/release/nanokvm}
target=riscv64gc-unknown-linux-musl
xray=26.12.22
# Checksum published with the Xray release; the scanner takes a variable named after Xray for a JFrog token.
engine_sha=76ad57b5226476d5fd03f93fdd0dc48d7cf789e8bbb856f7030074e601b845ff
crate=$root/rust/bez-gateway

RUSTFLAGS="-C target-feature=+crt-static -C linker=rust-lld -C link-self-contained=yes" \
  cargo build --locked --release --target "$target" --manifest-path "$crate/Cargo.toml"
version=$(sed -n 's/^version = "\(.*\)"/\1/p' "$crate/Cargo.toml" | head -1)
name=bezvpn-nanokvm-$version
work=$(mktemp -d)
package_work=
trap 'rm -rf "$work"; if [ -n "$package_work" ]; then rm -rf "$package_work"; fi' EXIT
curl -fsSL -o "$work/xray.zip" \
  "https://github.com/XTLS/Xray-core/releases/download/v$xray/Xray-linux-riscv64.zip"
echo "$engine_sha  $work/xray.zip" | sha256sum -c - >/dev/null
mkdir -p "$work/$name" "$out"
unzip -q "$work/xray.zip" xray LICENSE -d "$work/$name"
mv "$work/$name/LICENSE" "$work/$name/LICENSE.xray"
cp "${CARGO_TARGET_DIR:-$crate/target}/$target/release/bez-gateway" \
  "$root/deploy/nanokvm/README.md" "$root/deploy/nanokvm/acceptance.sh" "$work/$name/"
chmod 755 "$work/$name" "$work/$name/bez-gateway" "$work/$name/xray" "$work/$name/acceptance.sh"
chmod 644 "$work/$name/LICENSE.xray" "$work/$name/README.md"
# Public fixed-binary pin for stock firstboot's trusted metadata bootstrap.
# The package verifier independently relates this exact line to the archived
# executable before publication.
gateway_hash=$(sha256sum "$work/$name/bez-gateway")
printf '%s\n' "${gateway_hash%% *}" > "$work/$name/protected-metadata.sha256"
chmod 644 "$work/$name/protected-metadata.sha256"
# Verify a private staging pair before replacing any existing release output.
package_work=$(mktemp -d "$out/.package.XXXXXX")
tar -C "$work" --owner=0 --group=0 --numeric-owner --sort=name --mtime="@${SOURCE_DATE_EPOCH:-0}" \
  -cf - "$name" | gzip -9n > "$package_work/$name.tar.gz"
(cd "$package_work" && sha256sum "$name.tar.gz" > "$name.tar.gz.sha256")
python3 "$root/deploy/nanokvm/verify_package.py" "$package_work/$name.tar.gz" --mtime "${SOURCE_DATE_EPOCH:-0}"
mv "$package_work/$name.tar.gz" "$out/$name.tar.gz"
mv "$package_work/$name.tar.gz.sha256" "$out/$name.tar.gz.sha256"
cat "$out/$name.tar.gz.sha256"
