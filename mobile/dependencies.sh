# What the application is built from, each with its fingerprint. Sourced by the
# other scripts here.
SDK=${ANDROID_HOME:?the Android SDK}
NDK=${ANDROID_NDK_HOME:-$SDK/ndk/27.2.12479018}
BUILD_TOOLS=${BUILD_TOOLS:-$SDK/build-tools/35.0.0}
LLVM=$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin
API=26
CACHE=${BEZ_MOBILE_CACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/bezvpn-mobile}

# A phone is arm64; x64 is for the emulator.
ARCH=${BEZ_MOBILE_ARCH:-arm64}
case $ARCH in
  arm64)
    ABI=arm64-v8a TARGET=aarch64-linux-android XRAY_FILE=arm64-v8a
    XRAY_SHA=9298fad55abc8d55b5fac4445045446536b6e1d2f8f67a00a806397d0c94d9c3 ;;
  x64)
    ABI=x86_64 TARGET=x86_64-linux-android XRAY_FILE=amd64
    XRAY_SHA=fc8c3560833421b4eee1bbf8017ca31be155c2ac9ba67f068a00d04984ca4782 ;;
  *) echo "BEZ_MOBILE_ARCH: arm64 or x64" >&2; exit 1 ;;
esac
XRAY=https://github.com/XTLS/Xray-core/releases/download/v26.6.1/Xray-android-$XRAY_FILE.zip
OPENSSL=https://github.com/openssl/openssl/releases/download/openssl-3.5.4/openssl-3.5.4.tar.gz
OPENSSL_SHA=967311f84955316969bdb1d8d4b983718ef42338639c621ec4c34fddef355e99
CURL=https://curl.se/download/curl-8.16.0.tar.xz
CURL_SHA=40c8cddbcb6cc6251c03dea423a472a6cea4037be654ba5cf5dec6eb2d22ff1d

# Prints the path of the file; downloads it when it is not here yet.
fetch() {
  local to=$CACHE/${1##*/}
  mkdir -p "$CACHE"
  if ! echo "$2  $to" | sha256sum --check --status 2>/dev/null; then
    curl --fail --silent --show-error --location --retry 2 --output "$to" "$1"
    echo "$2  $to" | sha256sum --check --status || { echo "$1: другое содержимое" >&2; return 1; }
  fi
  echo "$to"
}
