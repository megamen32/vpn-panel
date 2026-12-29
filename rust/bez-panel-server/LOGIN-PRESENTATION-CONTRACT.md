> Historical migration notes. For current ownership, startup and tests see [README](README.md).

# GET /login staging contract

The native panel binary still returns 404 for this path. The candidate
contains a Rust renderer and a separate, test-only in-process HTTP adapter.
The test adapter cannot accept credentials and is not reachable outside
the test executable.

The existing GET handler resolves the current session exactly once
before responding. A resolved customer gets 302 with Location: /account
and an empty body; an anonymous visitor or a resolved admin gets user-mode
login HTML with exact Content-Type: text/html. A resolver error remains
an error (500 observed in Fastify); the test adapter does not port
Fastify's framework-generated error payload. POST /login is not owned
by this route, and the fixture does not invoke its resolver for POST.
Form submission, session establishment, cookies, and authorization remain
entirely in Fastify.

Run tests/check-login-http-baseline.mjs with Node 22. With an already
installed package tree elsewhere, VPN_PANEL_TEST_PACKAGE can point at its
package.json to resolve Fastify without installing dependencies.
Run cargo +1.82.0 test --locked --offline --test login_boundary for the
fixture. The renderer's check-login-parity.mjs separate check verifies
legacy body templates and, with an explicit renderer driver, output bytes.

Before cutover, inject an adapter to the existing trusted session
resolution boundary and prove middleware, framework error mapping,
method, redirect, and byte parity. A live handler must not infer the
resolved role from request input. Do not mount this test resolver in
the serving process or change either POST login endpoint. Keep Fastify
available as rollback and switch nothing before the comparison is green.

Rust library callers can use `bez_panel_server::presentation::login_page` and
`LoginKind` for the two escaped login presentations. The shared shell is
available as `page_with_static_body`; only static, trusted body templates are
accepted through that public function. These APIs do not resolve account
state, admit requests, issue credentials, post forms, or mount routes. The
test-only HTTP adapter calls the same exported presentation as other library
callers. Production login and admin remain in the legacy application.
