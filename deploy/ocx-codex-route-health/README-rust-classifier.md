# Optional Rust event classifier for the OCX watcher

The Python watcher still owns log framing, time and cooldowns, subprocesses,
and effect scheduling. With `BEZ_OCX_EVENT_CLASSIFIER` set to the absolute path
of the reviewed `bez-plan` build, the watcher uses the pure Rust classifier
for each bounded batch of allowlisted OCX transport facts. Raw logs, request
contents, full attempts and arbitrary provider data are not sent to Rust.

No service configuration is changed by this patch. Leaving the variable
unset retains the existing Python classifier. An explicitly selected missing,
failed or malformed classifier is an error, not a fallback or route refresh.

Fixture parity uses the actual Rust executable without reading OCX logs,
opening SSH, or applying anything to HAOS:

```sh
cargo build --locked --manifest-path rust/bez-autoheal/Cargo.toml -p bez-plan
test_bin="$PWD/rust/bez-autoheal/target/debug/bez-plan"
(cd deploy/ocx-codex-route-health &&
  BEZ_OCX_TEST_PLANNER_BIN="$test_bin" python3 -m unittest -v test_watch test_watch_native)
```
