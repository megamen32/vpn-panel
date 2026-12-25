# Native telemetry DDL

Neither Rust nor TypeScript startup calls it yet.
It uses the existing optional SQLx dependency and takes a caller-owned connection,
not a connection string or configuration from the environment.

Provenance: canonical public snapshot `1d81af82b0d2a2169771c91fdc95fc853c6825e0`,
`src/migrations.ts:155–193,225–228,251–260`. Preserve the two CREATEs,
four initial ancillary indexes, eight additive columns, then two matrix indexes.
The helper runs all 16 statements in one transaction. Other tables, auth/bootstrap,
catalog synchronization, permissions and routing are deliberately outside scope.

The test is ignored by default; an approved runner must provision a fresh
private socket-only PostgreSQL instance in a direct `/tmp/bezvpn-telemetry-ddl-*`
directory (owner-only mode 0700), regular non-symlink single-link marker
`.vpn-panel-disposable-fixture` (mode 0600), and its exact owned Unix socket,
role `fixture_owner`, database `postgres`, and empty `listen_addresses`.
The test independently rejects inherited PostgreSQL environment variable
names (any `PG*`), discards their values, and verifies fixture metadata before
constructing connection options. No production DATABASE_URL or credentials
are accepted.

On an approved isolated CI runner, build the test executable using the existing
pinned toolchain and SQLx feature, then run only that verified executable using
the dedicated environment-clearing wrapper:

```sh
cargo test --locked --features subscription-pg-sqlx --test telemetry_migration_pg --no-run
sh tests/telemetry_migration_pg_runner.sh <absolute-test-binary> <fixture-socket-dir> <fixture-port>
```

The wrapper uses `env -i` and only explicit fixture arguments, consistent with
the existing `tests/disposable_pg/run_sqlx.sh` runner. It does not create/start
a database. The existing public-only GitHub panel job calls the adjacent
`tests/disposable_pg/run_telemetry_sqlx.sh` harness, which creates and cleans up
its own fresh socket-only cluster before invoking this wrapper. Private draft
PRs do not run that public-only job; ordinary sanitized export is required.
No new workflow or deployment change is included. Two default
source tests cover synthetic PG variable names and temporary file metadata
without contacting PostgreSQL.

It creates new fixed-name fixture schemas, refuses existing ones, and leaves them
for destruction with that disposable server. Fresh and synthetic pre-column
shapes are migrated twice, with preserved rows, defaults, all six named indexes,
and unique sequence enforcement; a later index failure must roll back earlier
table/index creation while retaining a pre-existing malformed row.
