# Subscription consistency parity

Run `bash tests/fixtures/subscription-consistency/check.sh` with `rustc` and
`node` installed. It compares a checked-in, redacted golden result with
both the Rust function and the deterministic comparison expressions from
the TypeScript source. All inputs are synthetic; the fixture does not
import or start the old CLI or perform privileged file, DB, or network
operations. Build files are isolated under the project's `.tmp`.

The migrated function expects normalized observations. URL parsing, the
CLI argument/output contract, authenticated read adapters, and production
entrypoint cutover are deliberately not part of this fixture.
