#!/bin/sh
# Stage a Linux package from the exact clean checked-out commit. Does not deploy.
set -eu
die() { printf '%s\n' "$1" >&2; exit 1; }
[ "$#" -ge 3 ] && [ "$#" -le 4 ] ||
    die 'usage: stage-native-panel.sh COMMIT ABS_OUT ABS_CARGO_TARGET [release|debug]'
expected=$1
output=$2
target=$3
profile=${4:-release}
[ "$(uname -s)" = Linux ] || die 'native panel staging requires Linux'
[ "${#expected}" -eq 40 ] || die 'expected full source commit'
case "$expected" in *[!0-9a-f]*) die 'expected lowercase source commit';; esac
case "$output:$target" in /*:/*) ;; *) die 'output and target must be absolute';; esac
case "$profile" in debug) set --;; release) set -- --release;; *) die 'invalid native panel profile';; esac
root=$(CDPATH= cd -P -- "$(dirname -- "$0")/.." && pwd -P)
assert_source() {
    [ "$(git -C "$root" rev-parse --verify HEAD)" = "$expected" ] ||
        die 'native panel source commit mismatch'
    [ -z "$(git -C "$root" status --porcelain --untracked-files=normal)" ] ||
        die 'native panel staging requires clean source'
}
assert_source
python3 "$root/scripts/check-native-production-inventory.py" "$root"
[ ! -e "$output" ] && [ ! -L "$output" ] || die 'native panel output already exists'
out_parent=$(CDPATH= cd -P -- "$(dirname -- "$output")" && pwd -P)
target=$(CDPATH= cd -P -- "$target" && pwd -P)
case "$out_parent/" in "$root/"*) die 'native panel output must be outside source';; esac
case "$target/" in "$root/"*) die 'Cargo target must be outside source';; esac
out_name=$(basename -- "$output")
case "$out_name" in ''|.|..) die 'invalid native panel output';; esac
output=$out_parent/$out_name
stage=$(mktemp -d "$out_parent/.native-panel-stage.XXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
mkdir "$stage/bin" "$stage/assets"
# Only this explicit native package mode selects login support. Runtime still
# requires its own approved scoped database argument to mount the route.
features=subscription-pg-sqlx,native-login-runtime,native-install-grants
lock=$root/rust/bez-panel-server/Cargo.lock
lock_hash=$(sha256sum -- "$lock" | cut -d ' ' -f 1)
(
    cd -- "$root/rust/bez-panel-server"
    CARGO_INCREMENTAL=0 cargo +1.82.0 build "$@" --locked --offline --jobs 1 \
        --target-dir "$target" --bin bez-panel-server --features "$features" \
        --message-format json-render-diagnostics
) > "$stage/cargo-events"
binary=$(python3 - "$stage/cargo-events" "$root/rust/bez-panel-server/src/main.rs" "$target" <<'PY'
import json
import sys
from pathlib import Path

events, source, target = map(Path, sys.argv[1:])
matches = set()
with events.open(encoding="utf-8") as contents:
    for event in map(json.loads, contents):
        if event.get("reason") != "compiler-artifact" or not event.get("executable"):
            continue
        description = event.get("target", {})
        if description.get("name") != "bez-panel-server" or description.get("kind") != ["bin"]:
            continue
        if Path(description.get("src_path", "")).resolve() != source:
            continue
        binary = Path(event["executable"]).resolve(strict=True)
        if binary.is_file() and binary.is_relative_to(target):
            matches.add(binary)

if len(matches) != 1:
    raise SystemExit("missing unique checked-out native build executable")
print(matches.pop())
PY
)
assert_source
[ "$(sha256sum -- "$lock" | cut -d ' ' -f 1)" = "$lock_hash" ] ||
    die 'native panel lockfile changed during staging'
rm -- "$stage/cargo-events"
install -m 755 -- "$binary" "$stage/bin/bez-panel-server"
install -m 755 -- "$root/deploy/native-panel/start.sh" "$stage/start"
printf 'schema=bez.native-panel.stage.v1\nsource_commit=%s\ncargo_lock_sha256=%s\nrust_version=1.82.0\nprofile=%s\nfeatures=%s\n' \
    "$expected" "$lock_hash" "$profile" "$features" > "$stage/source.receipt"
(
    cd -- "$stage"
    sha256sum -- bin/bez-panel-server start source.receipt > SHA256SUMS
)
# Reserve only a fresh final directory; never replace any previous artifact.
mkdir -- "$output"
if ! mv -T -- "$stage" "$output"; then
    rmdir -- "$output" || :
    die 'could not finalize native panel staging'
fi
printf '%s\n' "$output"
