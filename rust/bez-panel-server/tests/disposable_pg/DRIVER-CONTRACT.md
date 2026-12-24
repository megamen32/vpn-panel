# Plain-subscription primary pool driver contract

The driver port is not exported or mounted. It specializes the injected
token store without selecting a pool, adding dependencies, or changing the
Fastify path. Psql is a disposable test driver only and is not acceptable
as a production bridge.

1. Select the eligible joined row with the exact existing parameterized
   SQL, through a primary pool, mapping only the named account/client
   fields. The legacy query returns st.token; never copy it into the
   Rust account projection, error, or logs. Zero eligible rows is 404.
2. Decode endpoint_scope as all/working per the accounts NOT NULL CHECK.
   An invalid value is schema drift and fails before the touch. Report
   a sanitized stage only, never raw driver errors through HTTP or logs.
3. Await the bound last-used UPDATE once, and preserve the legacy rule
   that zero affected rows is not a new return or retry condition.
   Keep the same non-transactional order: a subsequent scope failure
   does not reverse a successful touch. Never retry a request automatically
   across unknown execution or use this as a shadow-read path.
4. Use the existing assignment query ordered by sort_order/id, existing
   score/health reads, and existing orderAccountSubscriptionEndpoints
   policy with typed all/working, not a local unfiltered fallback.
5. The existing metadata adapter consumes the account projection and
   preserves exact Happ header rules. Device capture remains the current
   best-effort effect. Before cutover, preserve no-store and URL/log
   redaction for success, 404, and error responses. No raw UUID/token
   debug records are allowed. The public route remains disconnected.

No PostgreSQL Rust driver currently exists in either relevant lockfile.
A cached sqlx archive alone does not establish a locked Rust 1.82.0-compatible
graph. Pick and verify an exact offline locked driver with the owner before
runtime wiring. Exercise prepared bind, role restrictions, pool errors,
commit timing and scope parity against separate fixture databases first.
