# Native plain subscription HTTP gate

The optional SQLx library now provides SqlxSubscriptionPorts and
plain_subscription_router. Nothing calls this factory from the binary, main
router, startup configuration, or production paths. Its owner supplies an
already established primary pool, existing scoped endpoint selection, existing
Happ metadata and device capture, and typed endpoint link formatters. These
are deliberate cutover gates, not defaults or stubs exposed to the public.

GET resolves the opaque path token through the existing typed SQL boundary
before any metadata/render/capture, awaits one usage touch before scope, and
then uses the existing plain service. Only the six known Happ headers can
cross into the response; only the five legacy device-message headers reach
capture. All matched outcomes carry no-store. No URI or request logging is
installed here, no raw error is serialized, and the 500 retains legacy JSON
shape but uses a static generic message. Any outer access logger must omit
or redact the raw request URI before mounting. HEAD, malformed/duplicate
device header parity, external middleware and production TLS/auth remain
separate cutover checks.

Run one pinned Cargo invocation:
cargo +1.82.0 test --locked --offline --jobs 1 --features subscription-pg-sqlx --test subscription_sqlx_http_pg --no-run

Then run run_sqlx.sh with a private project HDD evidence directory and the
compiled subscription_sqlx_http_pg test executable. Set the exact full QA
SHA and VPN_PANEL_TEST_PACKAGE to the existing package metadata. The runner
first uses the exact Fastify callback, error handler, legacy lookup, and
real Hysteria2 producer with synthetic metadata/capture on a disposable
PostgreSQL Unix socket. It resets the fixture database before invoking
Axum against that same socket; it never duplicates real token writes. Both
check status, wire MIME/body/headers for valid and missing subscriptions,
effect order, and physical last_used_at. Fastify raw fixture error details and
Rust generic error message deliberately differ; response shape is preserved.
The live router's absence of this route is also asserted in the non-ignored
test. No TCP listener, production database, real DSN, or secrets are used.
