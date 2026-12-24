# Disposable PostgreSQL differential gate

This is test-only. It uses installed PostgreSQL 18, native binding in psql,
Node 22 plus existing Fastify/pg/Zod dependencies, and pinned Rust 1.82.0.
There is no production psql subprocess or database dependency.

On server100, create a private short-named project HDD .tmp directory for
logs and invoke run.sh with that directory. Set VPN_PANEL_TEST_PACKAGE to
the existing package.json used to resolve installed Node dependencies.
Set VPN_PANEL_TEST_EXPECTED_SHA to the full 40-character lowercase commit
SHA selected for verification. The value must match the checkout HEAD; the
fixture does not infer a base revision or rewrite repository files.
The runner creates, starts, and removes its own Unix-socket-only database.
It refuses non-HDD paths, active builds, excess I/O pressure, different
base source, and reruns using the same evidence directory. Keep evidence outside the checkout.

It seeds and checks 8 cases independently in Fastify HTTP inject and Rust
service (not Axum). Both verify actual last_used_at. Fixture roles/triggers
inject SELECT and UPDATE failures; missing scoped fixture rows simulate
scope failure. No live credentials, routes, metadata, or config are read.
