#!/usr/bin/env bash
# Android has no curl, and the client asks sites with it. Builds one program for
# HTTP(S) and SOCKS alone. Usage: build-curl.sh OUT_FILE
set -euo pipefail
source "$(dirname "$0")/dependencies.sh"
out=$(realpath -m "${1:?output file}")
ssl=$(fetch "$OPENSSL" "$OPENSSL_SHA") curl=$(fetch "$CURL" "$CURL_SHA")
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export ANDROID_NDK_ROOT=$NDK PATH=$LLVM:$PATH
tar --extract --file "$ssl" --directory "$work"
tar --extract --file "$curl" --directory "$work"
cd "$work"/openssl-*
./Configure "android-${ARCH/x64/x86_64}" "-D__ANDROID_API__=$API" no-shared no-tests no-apps no-docs \
  no-module no-engine no-legacy --prefix="$work/ssl" --libdir=lib > "$work/log" 2>&1
make -j"$(nproc)" build_libs >> "$work/log" 2>&1 && make install_dev >> "$work/log" 2>&1 || { tail -30 "$work/log" >&2; exit 1; }
cd "$work"/curl-*
off=()
for part in ldap docs manual ftp smtp imap pop3 rtsp telnet tftp dict gopher mqtt smb; do off+=("--disable-$part"); done
for part in libpsl zlib brotli zstd nghttp2 ca-bundle ca-path; do off+=("--without-$part"); done
{ CC=$TARGET$API-clang AR=llvm-ar RANLIB=llvm-ranlib ./configure --host=$TARGET \
  --with-openssl="$work/ssl" --disable-shared --enable-static "${off[@]}" && make -j"$(nproc)"; } >> "$work/log" 2>&1 \
  || { tail -30 "$work/log" >&2; exit 1; }
mkdir -p "$(dirname "$out")"
llvm-strip -o "$out" src/curl
