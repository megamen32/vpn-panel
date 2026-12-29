# Disposable PostgreSQL Rust gate

Requires PostgreSQL 18 (including psql) and Rust 1.82.0.
Pass run.sh a private short-named project HDD .tmp directory for logs.
Set VPN_PANEL_TEST_EXPECTED_SHA to the full 40-character lowercase commit
SHA selected for verification. The value must match the checkout HEAD; the
fixture does not infer a base revision or rewrite repository files.
The runner creates, starts, and removes its own Unix-socket-only database.
It refuses non-HDD paths, active builds, excess I/O pressure, different
base source, and reruns using the same evidence directory. Keep evidence outside the checkout.

It seeds and checks 8 cases in the Rust service, below HTTP. It verifies actual last_used_at. Fixture roles/triggers
inject SELECT and UPDATE failures; missing scoped fixture rows simulate
scope failure. No live credentials, routes, metadata, or config are read.
