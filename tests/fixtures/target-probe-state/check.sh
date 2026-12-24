#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
fixture=tests/fixtures/target-probe-state
module=rust/bez-autoheal/crates/bez-domain/src/target_probe_state.rs
mkdir -p .tmp
work="$(mktemp -d .tmp/target-probe-state-check.XXXXXXXX)"
trap 'rm -rf -- "$work"' EXIT
export TMPDIR="$PWD/$work"
rustc --edition 2021 --test "$module" -o "$work/unit"
"$work/unit"
rustc --edition 2021 "$fixture/parity.rs" -o "$work/parity"
"$work/parity" > "$work/rust"
python3 "$fixture/oracle.py" scripts/run-target-probe-scheduler.py > "$work/python"
diff -u "$work/python" "$work/rust"
test "$(wc -l < "$work/rust")" -eq 4
printf '%s\n' 'State patch parity: 6 simulated flows, 4 expected writes.'
rustc --edition 2021 "$fixture/runner.rs" -o "$work/runner"
python3 "$fixture/boundary.py" scripts/run-target-probe-scheduler.py "$work/runner" "$work"
