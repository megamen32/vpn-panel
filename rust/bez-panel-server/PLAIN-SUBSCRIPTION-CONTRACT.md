> Historical migration notes. For current ownership, startup and tests see [README](README.md).

# Plain subscription GET staging contract

The production route remains in Fastify. The Rust service is a reusable
ordering and body-assembly implementation, and only the in-process
fixture registers a Rust GET handler. There is no live auth adapter or
database, new reachable endpoint, network service, real configuration,
actual subscription token, or device in the fixture.

Existing GET /sub/:token/plain behavior:
1. Ask the existing token lookup for the bundle. Missing means 404 with
   text/plain; charset=utf-8 and exactly "subscription not found". No
   metadata, capture, or link rendering happens for a missing token.
2. For a known bundle, generate existing Happ metadata, then attempt
   HWID capture once. Metadata failure aborts before capture; capture
   storage error is intentionally non-fatal. The DB lookup, header and
   actual HWID handling remain externally injected and unchanged.
3. Render links for enabled endpoints in their original order, retaining
   order within each endpoint's formatter output. Join with LF and add
   one terminal LF; zero links still returns a single LF. On success
   emit 200 with text/plain; charset=utf-8 and metadata from the adapter.

tests/check-plain-subscription-baseline.mjs executes the exact Fastify
callback, TypeScript text assembly and actual Hysteria2 and VLESS URI
serializers using synthetic .invalid endpoints and one inert test UUID.
The Rust fixture constructs typed URI inputs and checks the same exact
bytes; neither fixture supplies canned URI output. It includes mixed
endpoint order, disabled and incomplete endpoints, direct/query/address
Hysteria2 SNI, strict TLS, and VLESS Reality and non-Reality WS/TLS.
VLESS coverage includes legacy absent-kind/defaults behavior, required
Reality fields, required non-Reality transport, JavaScript query ordering,
preserved key positions during replacement, removed legacy noises for
Reality, optional fragment, labels, and different query/fragment encoding.

Token admission has its own typed injected repository boundary. Exact
legacy SQL uses one bound token parameter and requires enabled token,
VPN client and account. Missing or disabled outcomes are indistinguishable
404; no usage touch or scoped fetch happens. Admission awaits one usage
touch, then calls the existing scope adapter with the admitted client ID
and all/working scope. Touch failure prevents scope. Scope failure follows
the touch and prevents route-level metadata, capture and rendering.
Both fixtures enforce no-store on all statuses, and confirm the synthetic
subscription token is not emitted in the body. Logging is disabled in
fixtures; before mounting keep the live redaction policy, including raw
URL path and query handling. No production logger is changed.

The exact TypeScript bundleByToken callback runs against a fake SQL pool,
and its two statements are compared directly with the Rust constants.
No PostgreSQL driver or instance was linked or used. The existing
endpointsForClient ranking/filtering policy, full Happ metadata and
device capture still require real adapters. Shadow comparisons reuse an
already admitted snapshot and never invoke the serving adapter twice.
HEAD, malformed paths, adjacent formats and linkSlots remain unchanged.

Before mounting anything, wire and verify a single PostgreSQL primary
adapter under the same query, role, error and redaction rules; preserve
existing scope implementation and side-effect ownership. Fastify remains
the live source and rollback path until separate cutover approval.
