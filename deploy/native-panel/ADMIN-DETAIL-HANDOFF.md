# Native admin user detail (conditional candidate)

The native GET /admin/users/:id is an opt-in runtime path. It requires the existing
admin and account settings startup plus --admin-detail-manifest with an absolute,
owner-qualified manifest: schemaVersion 1, readPgEnv (separate local database role),
providerCode (redacted public Happ provider code, never auth_key). It uses the same
already approved account settings/publication object as the ordinary account page.

The detail reader must be a distinct, exact read-only role on the same database as
the admin/account sources. Startup checks the named columns and rejects additional
non-system reads, INSERT/UPDATE/DELETE/TRUNCATE/trigger/CREATE and privileged or
member roles. This release adds no production grants. All target data, assigned
rank inputs and support consent/freshness are read inside one REPEATABLE READ READ
ONLY transaction after fresh admin admission. No real provider call/support action,
credential writer, token last-used write or alternative catalog authority exists.

The stage fixture runs a private disposable PostgreSQL cluster using synthetic data,
three independently issued temporary grants per token-bearing target, exact legacy
Node page projection, two versions of an observed source across a blocked support
read, and role/target/expiry/no-write denials.

**Release version gate:** the exact release branch presently declares
`src/bez-version.ts` client version 1.4.3, even though its branch is named 1.4.4.
The fixture intentionally derives the published desktop artifact version from
this same legacy declaration and gives the native account settings the identical
version. Do not silently substitute the branch name. Before any 1.4.4 publication,
review and explicitly align VERSION/client version, native runtime and all package
and receipt manifests, public artifacts/checksums and auto-update channel to the
same exact release source. No version bump or production publication in this slice.

This is not a full panel cutover. The GET's existing operator forms retain their
legacy URLs, some of whose write handlers are still Node-owned/unported. Do not
switch production startup until all owners and corresponding route families are
qualified. Rollback: disable the optional native detail startup manifest or
reviewed revert of this native candidate; existing Node authority is unchanged.

### Diagnostic macOS configuration parity
Optional `--diagnostic-macos-config` requires the existing diagnostic ASCII
sing-box token-serving pool and the same admitted SmartDNS delivery manifest.
The startup loads that manifest once and shares the canonical policy reader:
no parallel policy authority, no account-read role expansion. GET
`/api/user/macos-config` does exactly the existing token lookup/touch/scoped
endpoint preparation (including one successful touch before any downstream
failure). It has no device/HWID capture capability. Invalid/missing/duplicate
or malformed token query fails closed; the response is no-store. Node full
self-contained configuration parity is tested by synthetic fixture. This is
diagnostic ASCII only, not qualified production subscription collation or a
production startup switch; omit the optional flag to roll back. The default
Node panel and all existing production permissions remain unchanged.

### Optional SmartDNS user generate/toggle writer
The existing canonical client mutation CTE is shared with the strictly fenced
legacy ranking fixture. Optional `--admin-smart-dns-writer-pg-env NAME` requires
a distinct PG role on the same admin database; exact effective column grants
only, no token/password/client-ID SELECT, unrelated writes, role inheritance,
schema creation, or sequence rights. GET/query and gateway synchronization owners
are not altered. POST generate rotates a 48-lowerhex client ID and enables;
toggle changes enabled and updated_at only. Both use admin admission and
configured same-origin checks before mutation; unknown receipt never redirects
success and is not retried. Legacy accepts raw numeric aliases (Node oracle:
`02` -> 302 `/admin/users/02`, repository receives `02`); the native writer
intentionally rejects noncanonical decimal ids before effects. Real synthetic
Unix PG fixture proves exact successful contracts, absent/nonuser denials,
disabled user, atomic unique collision rollback and concurrent generation.
No production DB grants, actual user mutation or immediate gateway convergence
claimed. Omit the optional flag or use reviewed normal revert to roll back.

### Disposable-only account DELETE owner (not production coverage)
The Linux-only `--admin-account-delete-fixture-pg-env NAME` is intentionally
limited to the protected /var/tmp fixture root, private Unix socket, exact
fixture role, owner-only single-link nonce marker and matching random
PostgreSQL cluster_name; no production cluster can accidentally mount it.
It uses the same canonical Node DELETE predicate (id and role=user), one
transaction and only SELECT(id,role)/DELETE(accounts). Local FK cascade /
SET NULL semantics and the idempotent response for absent/nonuser IDs are
preserved. Cookie-admin same-origin and canonical positive decimal IDs are
intentional hardening, including refusal of Node's raw leading-zero alias.
Unexpected commit result is not retried. Actual synthetic fixture tests all
local dependents and SET NULL references, failed child cascade rollback,
concurrent deletion and overbroad role / marker admission denial. No external
provider/Happ/Go cleanup, no global revocation claim, no production delete
authority. This fixture-only method is not counted as production-ready or as
another conditional admin method. Omit the fixture flag to roll back.

### Disposable-only endpoint health ingestion (not production coverage)
`--admin-endpoint-health-fixture-pg-env NAME` is guarded by the same private
Unix fixture cluster identity machinery as disposable account deletion, with
its own exact fixture role, protected nonce marker and random cluster_name.
Only after owner admission does the optional route load the existing canonical
`VPN_PANEL_HEALTH_API_KEY` environment setting. It reuses constant-time bearer
admission and the existing eligible-cookie session reader; admin cookie without
an explicit valid bearer requires configured same-origin evidence. Unauthorized
and ordinary user failures preserve 401/403. No real key is fetched or logged.
The existing Node endpoint-health row projection, error-row skip, input-order
duplicates and received-count response are retained. Native deliberately
validates actual PG integer boundaries and uses one transaction for the whole
batch instead of Node's partial commits, with one transaction checked_at clock.
Unknown outcome never reports success or retries; no outgoing HTTP, network,
SSH, Go, production DB grant or real telemetry mutation is introduced. Actual
installed disposable PG POST→GET fixture covers exact fields, failed atomic FK
and numeric rollback, body bound, concurrent complete rows and owner/key/role
denials. This remains a fixture-only write, not counted as production-ready or
another conditional admin method. Omit the fixture flag to roll back.
