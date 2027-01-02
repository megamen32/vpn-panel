#!/usr/bin/env bash
# The public Node/Rust-fixture gate, used by main, fork/off-mode PRs and integration.
set -euo pipefail

export CI=true BEZ_PWSH=/usr/bin/pwsh RUSTUP_TOOLCHAIN=1.82.0 CARGO_BUILD_JOBS=2
export BEZ_SOURCE_COMMIT="${GITHUB_SHA:?GitHub Actions source commit required}"
export CARGO_TARGET_DIR="${RUNNER_TEMP:?GitHub Actions temporary directory required}/bez-rust-target"
sudo apt-get update
sudo apt-get install --yes --no-install-recommends ripgrep
test -x "$BEZ_PWSH"
rustup toolchain install 1.82.0 --profile minimal
cargo build --locked --manifest-path rust/bez-autoheal/Cargo.toml -p bez-plan
export BEZ_PLAN_TEST_BIN="$CARGO_TARGET_DIR/debug/bez-plan"
npm ci
npm run test:serial
npm run build
