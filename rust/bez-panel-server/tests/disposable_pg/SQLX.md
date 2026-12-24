# Optional SQLx PostgreSQL gate

The feature subscription-pg-sqlx adds a driver adapter only. It accepts an
already configured primary PgPool, issues the exact enabled-join and touch
with bound parameters, and delegates endpoint ordering to the existing scope
policy. The default Rust server and Fastify routes are unchanged. No
production process spawns psql. The tests use it only to seed a private
disposable PostgreSQL 18 instance, reachable by an isolated Unix socket.

Use pinned Rust 1.82.0 and the locked dependency graph. SQLx itself is
0.8.6; home 0.5.11 is pinned to avoid an MSRV increase. The URL resolver is
locked to 2.4.1, already used in the existing Rust workspace, because the
newer IDNA/ICU graph can require Rust newer than 1.82. An optional Cargo
feature does not imply runtime use. Do not mount the route from this patch.

Build only the integration executable:
cargo +1.82.0 test --locked --offline --jobs 1 --features subscription-pg-sqlx --test subscription_sqlx_pg --no-run

Then invoke run_sqlx.sh with an existing private HDD evidence directory and
that exact executable, setting VPN_PANEL_TEST_EXPECTED_SHA to the full QA
SHA. The runner seeds synthetic fixtures, asserts no TCP listener, executes
the ignored test and removes the database. All environment and paths are
explicit; no actual credentials or DSN are consulted.

Before any rollout, pass a primary pool built with the verified existing
role, connection limits and configured trust chain. For TLS-enabled
connections explicitly require verified certificate and hostname with the
approved CA, not SQLx's default Prefer; fail closed if configuration is
ambiguous. SQLx 0.8.6's SCRAM path does not prove SCRAM-PLUS channel binding.
If policy requires channel binding, select and validate a supporting
driver rather than loosening policy. This fixture proves actual SQL
binding/effects, not network TLS, production authentication, actual
scope rankings, Happ metadata, cookie handling or route ownership.
