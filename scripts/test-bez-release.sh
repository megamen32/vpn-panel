#!/bin/bash
# Releases a version whole, with GitHub and the network played by
# fixtures/release-world.mjs, and the programs by small files.
# Protects: nothing goes out from another commit, without the checks, without
# words for people or without a yes; a release that broke halfway goes on; at
# the end every place gives the same version.
# Usage: test-bez-release.sh   (Linux, needs cargo, node, zip, unzip and sha256sum)
set -euo pipefail
export LC_ALL=C.UTF-8
source=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
export RELEASE_WORLD=$work/world
commit=$(printf '1%.0s' {1..40}) version=1.5.0
say() { printf '\n== %s\n' "$1"; }
fail() { echo "FAILED: $1" >&2; cat "$work/answer" >&2 || true; exit 1; }

say "The release program, trusting a key made here"
# The key has to be in the published list, so this is a copy of the sources.
mkdir "$work/copy"
tar --create --exclude=rust/bez-autoheal/target --directory "$source" rust/bez-autoheal config CHANGELOG.md src/bez-version.ts |
  tar --extract --directory "$work/copy"
target=${CARGO_TARGET_DIR:-$source/rust/bez-autoheal/target}/release-test
build() { cargo build --locked --quiet --manifest-path "$work/copy/rust/bez-autoheal/Cargo.toml" -p bez-release --target-dir "$target"; }
build
key=$("$target/debug/bez-release-sign" key "$work/release.key")
echo "$key" >> "$work/copy/rust/bez-autoheal/assets/release-keys.txt"
build

say "What GitHub built"
mkdir -p "$work/bin" "$RELEASE_WORLD/source/src" "$RELEASE_WORLD/site"
for name in gh curl; do
  printf '#!/bin/sh\nexec node "%s" "$@"\n' "$work/$name/$name" > "$work/bin/$name"
  chmod +x "$work/bin/$name"; mkdir "$work/$name"
  cp "$source/scripts/fixtures/release-world.mjs" "$work/$name/$name"
  echo '{"type":"module"}' > "$work/$name/package.json"
done
export PATH=$work/bin:$PATH
sum() { sha256sum "$1" | cut -d' ' -f1; }
size() { stat -c %s "$1"; }
keep() { # PLATFORM: as GitHub keeps it
  local folder=$RELEASE_WORLD/artifacts/bezvpn-release-$1
  rm -f "$folder.zip"; (cd "$folder" && zip -q -r "$folder.zip" .)
}
for platform in linux-x64 linux-arm64 macos-x64 macos-arm64 windows-x64 windows-arm64; do
  folder=$RELEASE_WORLD/artifacts/bezvpn-release-$platform ending='' kind=tar.gz; mkdir -p "$folder"/{parts,installer}
  case $platform in windows-*) ending=.exe kind=exe ;; macos-*) kind=pkg ;; esac
  list=
  for pair in bez=bezvpn bez-tray=bezvpn-tray bez-native-xray=bezvpn-engine bez-native-dns=bezvpn-dns; do
    name=${pair%=*} file=$folder/parts/${pair#*=}$ending; printf '%s %s %s' "$name" "$platform" "$key" > "$file"
    list+="${list:+,}\"$name\":{\"sha256\":\"$(sum "$file")\",\"bytes\":$(size "$file")}"
  done
  for name in "xray$ending" "sing-box$ending" geoip.dat geosite.dat bezvpn-setup; do echo "$name" > "$folder/parts/$name"; done
  same="\"sourceCommit\":\"$commit\",\"version\":\"$version\",\"platform\":\"$platform\""
  echo "{\"schema\":\"bez.runtime.v1\",$same,\"artifacts\":{$list}}" > "$folder/parts/runtime-manifest.json"
  name=BezVPN-$version-$platform.$kind; echo "installer $platform" > "$folder/installer/$name"
  echo "{\"schema\":\"bez.desktop.installer.v1\",$same,\"file\":\"$name\",\"size\":$(size "$folder/installer/$name"),\"sha256\":\"$(sum "$folder/installer/$name")\"}" > "$folder/installer/$name.json"
  keep "$platform"
done
echo "export const BEZ_CLIENT_VERSION = \"$version\";" > "$RELEASE_WORLD/source/src/bez-version.ts"
changelog() { printf '# Изменения\n\n## %s%s\n\n### Для пользователя\n- Работает на Linux\n\n### Панель\n- Другое\n' "$version" "$1" > "$RELEASE_WORLD/source/CHANGELOG.md"; }
runs() { # CONCLUSION of the last check
  local list= number=0 file
  for file in bez-native-linux bez-native-macos bez-native-windows bez-windows-vpn bez-rust-autoheal ci; do
    number=$((number + 1))
    list+="${list:+,}{\"id\":$number,\"run_number\":$number,\"path\":\".github/workflows/$file.yml\",\"status\":\"completed\",\"conclusion\":\"$([[ $file == ci ]] && echo "$1" || echo success)\",\"html_url\":\"https://example.org/$file\"}"
  done
  echo "{\"commit\":\"$commit\",\"tag\":\"v$version\",\"runs\":[$list]${2:-}}" > "$RELEASE_WORLD/github.json"
}
site=$RELEASE_WORLD/site
echo token > "$work/token"
cat > "$work/config.json" <<JSON
{"github":"a/b","work":"$work/releases",
 "site":{"address":"https://vpn.example.org","token_file":"$work/token","restart":["cp","$site/version.env","$RELEASE_WORLD/running.env"],
 "folders":{"installers":"$site/installers","channels":"$site/channels","releases":"$site/releases","version_file":"$site/version.env"}}}
JSON
# The key lies on another computer, which has no site.
echo "{\"github\":\"a/b\",\"work\":\"$work/apart\",\"key\":\"$work/release.key\"}" > "$work/signer.json"
signed=$work/apart/$version-$commit/signatures.json config=$work/config.json
release() { "$target/debug/bez-release" "$version" --config "$config" "$@" > "$work/answer" 2>&1; }
refused() { # WHAT REASON [ANSWER]
  if release --signatures "${made:-$signed}" <<< "${3:-$version}"; then fail "released: $1"; fi
  grep -qF "$2" "$work/answer" || fail "$1: the reason is not told"
  [[ $(ls -A "$site") == "${before:-}" ]] && ! grep -q '"isDraft":false' "$RELEASE_WORLD/github.json" || fail "$1: something was given out"
  echo "$1: $(tail -n 1 "$work/answer")"
}

say "Signed on the computer with the key"
changelog ' — 10 января 2027'; runs success
# That computer has no `gh`: the builds are carried to it from the other one.
mkdir "$work/carried"; cp "$RELEASE_WORLD"/artifacts/*.zip "$work/carried/"
mv "$work/bin/gh" "$work/no-gh"
carried() { config=$work/signer.json release --prepare --zips "$work/carried"; }
echo more >> "$work/carried/bezvpn-release-macos-x64.zip"
if carried; then fail "signed a build that was changed on the way"; fi
grep -qF "не тот, что собрал GitHub" "$work/answer" || fail "a changed build is not named"
cp "$RELEASE_WORLD/artifacts/bezvpn-release-macos-x64.zip" "$work/carried/"
runs failure
if carried; then fail "signed a build with a failed check"; fi
runs success
carried || fail "nothing was signed"
tail -n 2 "$work/answer"
mv "$work/no-gh" "$work/bin/gh"
if config=$work/signer.json release --yes; then fail "released from a computer without the site"; fi
if release --yes; then fail "released without the key and without signatures"; fi
grep -qF "здесь нет ключа" "$work/answer" || fail "the lack of the key is not told"

say "What must not go out"
runs failure
refused "a failed check" "https://example.org/ci"
runs success; changelog ' — в разработке'
refused "a version without a date" "нет даты выхода"
changelog ' — 10 января 2027'
refused "no yes" "Ничего не выпущено" "нет"
part=$RELEASE_WORLD/artifacts/bezvpn-release-windows-x64/parts/bezvpn.exe
cp "$part" "$work/kept"; echo changed >> "$part"; keep windows-x64; rm -rf "$work/releases"
refused "a program that is not the listed one" "программы не от версии"
cp "$work/kept" "$part"; keep windows-x64; rm -rf "$work/releases"
sed 's/"commit": "1/"commit": "2/' "$signed" > "$work/other.json"
made=$work/other.json refused "signatures of another build" "из сборки 2"
sed -E 's/("linux-x64": ")(.)/\1\2\2/; s/("linux-x64": "..)(.*).(",?)$/\1\2\3/' "$signed" > "$work/other.json"
made=$work/other.json refused "signatures of other files" "подпись не от этих файлов"
runs success ',"latest":"v1.5.1"'
refused "a version older than the one people have" "уже получают 1.5.1"

runs success
refused "a version that leaves Macs with 1.4.4 behind" "сначала выпустите 1.4.5"

say "The connection breaks, then the same command goes on"
for mac in macos-arm64 macos-x64; do
  mkdir -p "$site/channels/$mac"; echo '{"version":"1.4.5"}' > "$site/channels/$mac/current.json"
done
runs success ',"uploads":5'
before='channels'
refused "half of the files" "the connection broke"
sed -i 's/"uploads":0/"uploads":null/' "$RELEASE_WORLD/github.json"
release --signatures "$signed" <<< "$version" || fail "the release did not go on"
grep -q "BezVPN $version раздаётся везде" "$work/answer" || fail "not everywhere"
cat "$work/answer"

say "What people get"
for platform in linux-x64 macos-arm64 windows-x64; do
  grep -q "\"version\": \"$version\"" "$site/releases/$platform/release.json" || fail "$platform is not given"
done
grep -q 1.4.5 "$site/channels/macos-arm64/bridge.json" || fail "Macs with 1.4.4 are left behind"
grep -q "\"$version\"" "$site/channels/macos-arm64/current.json" || fail "Macs with 1.4.5 are left behind"
grep -q "Работает на Linux" "$RELEASE_WORLD/github.json" || fail "no words about the version"
if grep -q "Другое" "$RELEASE_WORLD/github.json"; then fail "inner words went to people"; fi
[[ $(node -p 'const names=JSON.parse(require("fs").readFileSync(process.argv[1])).release.assets.map(a=>a.name); names.length===new Set(names).size' "$RELEASE_WORLD/github.json") == true ]] || fail "a file was loaded twice"
release --signatures "$signed" --yes || fail "the second time is not quiet"
say "Everything passed"
