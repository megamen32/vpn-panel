# Subscription consistency parity

Run `bash tests/fixtures/subscription-consistency/check.sh` with `rustc`.
It compares the Rust function with a checked-in, redacted golden result.
All inputs are synthetic; the fixture does not perform privileged file, DB, or network
operations. Build files are isolated under the project's `.tmp`.

The migrated function expects normalized observations. URL parsing, the
CLI argument/output contract, authenticated read adapters, and production
entrypoint cutover are deliberately not part of this fixture.
