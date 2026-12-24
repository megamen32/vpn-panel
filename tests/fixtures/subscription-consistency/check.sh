#!/usr/bin/env bash
# Offline comparison of deterministic predicates only; never run the old CLI.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
repository="$(cd "$here/../../.." && pwd -P)"
mkdir -p "$repository/.tmp"
scratch="$(mktemp -d "$repository/.tmp/subscription-consistency.XXXXXXXX")"
trap 'rm -rf -- "$scratch"' EXIT
export TMPDIR="$scratch"
rustc --edition 2021 "$here/native.rs" -o "$scratch/native"
node "$here/legacy.mjs" > "$scratch/legacy.txt"
"$scratch/native" > "$scratch/native.txt"
diff -u "$here/expected.txt" "$scratch/legacy.txt"
diff -u "$scratch/legacy.txt" "$scratch/native.txt"
printf 'Subscription consistency: 3 offline fixtures passed.\n'
