# Sourced after linux-computer.sh by the tests of updates. Gives `publish`, which
# lays a version out as a public release, and questions to the installed client.
# The caller sets `build`, the folder of build-test-update.sh, and `platform`.
latest=$work/releases/megamen32/vpn-panel/releases/latest/download
publish() { # KEY VERSION COMMIT FOLDER
  rm -rf "$work/pack"; "$build/sign" pack-for-test "$build/$1.key" "$2" "$3" "$platform" "$4" "$work/pack" > /dev/null || fail "pack"
  mkdir -p "$latest" "$latest/../../download/v$2"
  cp "$work/pack/$platform/release.json" "$latest/$platform.json"; cp "$work/pack/$platform/release.sig" "$latest/$platform.sig"
  cp "$work/pack/files/"* "$latest/../../download/v$2/"
}
commit() { printf "$1%.0s" {1..40}; }
bezvpn() { person bezvpn "$@"; }
installed() { bezvpn runtime identity --json | python3 -I -c 'import json, sys; print(json.load(sys.stdin)["version"])'; }
works() { [[ $(at_home curl --silent --max-time 4 --proxy http://127.0.0.1:10809 http://blocked.example/) == site\ * ]]; }
page_version() { [[ $(at_home curl --silent --max-time 5 http://127.0.0.1:28110/api/v1/state) == *"\"sourceCommit\":\"$1\""* ]]; }
