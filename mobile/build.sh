#!/usr/bin/env bash
# Builds the application. Usage: build.sh OUT_DIR
# BEZ_HOME_SITE: the site whose sign-in the page offers, https://…
# BEZ_KEYSTORE and BEZ_KEYSTORE_PASSWORD_FILE: the key of a release; without
# them the application is signed for tests.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
source "$here/dependencies.sh"
out=$(realpath -m "${1:?output directory}")
repository=$(cd "$here/.." && pwd)
version=${BEZ_RELEASE_VERSION:?the version, such as 1.6.0}
commit=${BEZ_SOURCE_COMMIT:-$(git -C "$repository" rev-parse HEAD)}
IFS=. read -r major minor patch <<< "${version%%-*}"
code=${BEZ_VERSION_CODE:-$((major * 1000000 + minor * 10000 + patch * 100))}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$out" "$work"/{"lib/$ABI",assets,classes,dex,res/drawable}

# The programs, under names that Android agrees to extract.
[[ -x $CACHE/curl-$ARCH-$CURL_SHA ]] || "$here/build-curl.sh" "$CACHE/curl-$ARCH-$CURL_SHA"
cp "$CACHE/curl-$ARCH-$CURL_SHA" "$work/lib/$ABI/libcurl.so"
unzip -q "$(fetch "$XRAY" "$XRAY_SHA")" -d "$work/xray"
mv "$work/xray/xray" "$work/lib/$ABI/libxray.so"
mv "$work"/xray/{geoip,geosite}.dat "$work/assets/"
name=${TARGET//-/_}
export "CC_$name=$LLVM/$TARGET$API-clang" "AR_$name=$LLVM/llvm-ar" "CARGO_TARGET_${name^^}_LINKER=$LLVM/$TARGET$API-clang"
export BEZ_RELEASE_VERSION=$version BEZ_SOURCE_COMMIT=$commit
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-$CACHE/target}
(cd "$repository/rust/bez-autoheal" && cargo build --locked --release --target "$TARGET" \
  -p bez-agent --bin bezvpn --bin bezvpn-engine)
for program in bezvpn bezvpn-engine; do
  "$LLVM/llvm-strip" -o "$work/lib/$ABI/lib$program.so" "$CARGO_TARGET_DIR/$TARGET/release/$program"
done
if [[ -n ${BEZ_HOME_SITE:-} ]]; then printf %s "$BEZ_HOME_SITE" > "$work/assets/home-site"; fi

# The window around the page.
android=$SDK/platforms/android-35/android.jar
cp -R "$here/android/res" "$work/"
cp "$repository/rust/bez-autoheal/assets/icon/app-256.png" "$work/res/drawable/icon.png"
"$BUILD_TOOLS/aapt2" compile --dir "$work/res" -o "$work/res.zip"
"$BUILD_TOOLS/aapt2" link -I "$android" --manifest "$here/android/AndroidManifest.xml" \
  --version-name "$version" --version-code "$code" ${BEZ_DEBUGGABLE:+--debug-mode} \
  -A "$work/assets" --java "$work/gen" -o "$work/raw.apk" "$work/res.zip"
javac -Xlint:-options -encoding UTF-8 --release 17 -cp "$android" -d "$work/classes" \
  "$here"/android/*.java "$work"/gen/com/bezrabotnyi/mobile/R.java
"$BUILD_TOOLS/d8" --release --min-api $API --lib "$android" --output "$work/dex" \
  "$work"/classes/com/bezrabotnyi/mobile/*.class
(cd "$work/dex" && zip -q ../raw.apk classes.dex)
(cd "$work" && zip -qr raw.apk lib)
"$BUILD_TOOLS/zipalign" -f 4 "$work/raw.apk" "$work/aligned.apk"

apk=$out/BezVPN-$version-android-$ARCH.apk
if [[ -n ${BEZ_KEYSTORE:-} ]]; then
  "$BUILD_TOOLS/apksigner" sign --ks "$BEZ_KEYSTORE" \
    --ks-pass "file:${BEZ_KEYSTORE_PASSWORD_FILE:?}" --out "$apk" "$work/aligned.apk"
else
  key=$CACHE/test.keystore
  [[ -f $key ]] || keytool -genkeypair -keystore "$key" -storepass android -keypass android \
    -alias test -keyalg RSA -keysize 2048 -validity 10000 -dname "CN=BezVPN test" 2> /dev/null
  "$BUILD_TOOLS/apksigner" sign --ks "$key" --ks-pass pass:android --out "$apk" "$work/aligned.apk"
fi
"$BUILD_TOOLS/apksigner" verify "$apk"
rm -f "$apk.idsig"
ls -l "$apk"
