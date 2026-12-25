# Linux native panel staging (isolated)

The current production package still runs Node. This separate staging artifact
uses the actual Rust panel executable and explicitly configured native routes.
Login support is opt-in and creates sessions through a separately scoped
database connection.
It does not replace the production package, migrate or bootstrap a database,
load the legacy secure credentials, run Smart DNS delivery, or contact HAOS.

From the clean, exact checkout to stage, with a pre-existing external Cargo
target and an external output parent (prefer a disk filesystem):

    COMMIT=$(git rev-parse HEAD)
    scripts/stage-native-panel.sh "$COMMIT" /var/tmp/native-panel /var/tmp/cargo-target release

The direct path needs Rust/Cargo 1.82.0, a populated offline Cargo dependency
cache, Git, Python 3 and standard Linux tools at build time, not Node. The
existing release staging command also accepts an explicit alternate entry:

    node scripts/stage-bez-release.mjs --native-panel --commit "$COMMIT" \
      --out /var/tmp/native-panel --cargo-target /var/tmp/cargo-target --profile release

Native mode rejects Node-package options, including installer/env/public-export
options. Ordinary release staging is unchanged. For smaller disposable
acceptance builds choose the explicit debug profile on either entry.

Verify the staged receipt and checksums before using an artifact:

    (cd /var/tmp/native-panel && sha256sum --strict --check SHA256SUMS)

The result contains the installed start entrypoint, Rust binary, asset directory
and source receipt (exact commit, lockfile SHA-256, toolchain and profile). Its checksummed source receipt records the fixed Cargo feature set
(subscription-pg-sqlx,native-login-runtime). This does not activate login:
the installed binary still requires the explicit --session-login-pg-env
argument and its own restricted database role. Do not pass password or
session data in package files or command arguments. No
private policy, database configuration, or Node source/dependency tree is staged.
This receipt is not a signature or authorization to deploy.

Invoke the staged start script by absolute path. Existing installations can
still pass: loopback port, public base URL, explicit database environment
variable name and absolute delivery manifest path. The equivalent explicit
native options can coexist with the diagnostic Mobileconfig fixture:

    /var/tmp/native-panel/start 0 https://panel.example.test \
      --admin-users-pg-env STAGE_ADMIN_DB \
      --smart-dns-delivery-manifest /var/tmp/disposable-delivery.json \
      --diagnostic-mobileconfig-ascii-pg-env STAGE_MOBILECONFIG_DB

Supply distinct approved environment names and only disposable PostgreSQL
connections. The installed Rust binary validates the flags and order; the
launcher does not look up credentials, read source files, or provide a fallback.
Never put credentials in the package or its arguments.

For diagnostic sing-box on the same installed process, append both flags:

    --diagnostic-sing-box-ascii-pg-env STAGE_SING_BOX_DB \
    --sing-box-settings /var/tmp/approved-sing-box-projection.json

The database name is independently configured. The settings file is a private,
absolute, regular file with exactly `sni`, `fingerprint`, `flow`,
`publicBaseUrl` and `catalogUserFacing` (an array). Supply an approved
projection of the existing rendering defaults and public catalog, not the
secure configuration itself. The base URL must match the launcher's public
base exactly. Do not copy secret settings into this file or into the artifact.
As with diagnostic Mobileconfig, the verified ASCII ranking is intentionally
bounded; this is not evidence that the production locale and assignments are
qualified for a cutover.

The installed acceptance test consumes that exact packaged launcher:

    BEZ_PANEL_NATIVE_PACKAGE=/var/tmp/native-panel \
    BEZ_PANEL_NATIVE_PACKAGE_COMMIT="$COMMIT" \
    BEZ_PANEL_DISPOSABLE_PG_BIN=/usr/lib/postgresql/18/bin \
      cargo test --locked --offline --manifest-path rust/bez-panel-server/Cargo.toml \
        --features subscription-pg-sqlx --test admin_users_startup \
        installed_native_panel_ordinary_start_serves_delivery_without_node \
        -- --include-ignored --test-threads=1

The test verifies receipt and artifact bytes, then uses a cleared environment
and empty PATH for packaged startup. It tests invalid config, existing public
and admitted admin reads, and Smart DNS status against disposable PostgreSQL.
It does not certify production DB/TLS, login/logout, all routes, or rollout.


The separate synthetic installed login gate takes the same staged package as
fixture-bundle within its disposable login lab. Pass its exact source commit as
BEZ_PANEL_EXPECTED_NATIVE_PACKAGE_COMMIT so the login test checks the source
and feature receipt plus all packaged hashes before running the native launcher.
This does not certify external PostgreSQL, TLS, or production login deployment.

On Linux the explicit native package also supports
`--account-settings-manifest /absolute/path/settings.json` after any other
optional startup flags, with `--session-login-pg-env NAME` required. This is
not the default startup and does not switch the deployed panel. The explicit
owner-scoped manifest names a distinct read-only database environment
(`readPgEnv`), qualified locale (`node-ascii-v1`), infrastructure catalog
order (`builtInOrder`), VLESS defaults (`flow`, `sni`, `fingerprint`,
`fragment`), and the approved sibling artifact directory/version. It uses
the existing HTTPS startup base, only localhost, and an independent existing
login-writer role. Package availability is an integrity-checked startup
snapshot; restart on a candidate artifact publication change. The installed
page can still link to paths served by the legacy package or subscriptions.

With the same explicit account manifest the shared, non-personal package can
be downloaded from `/install/bez-package/:platform`. Every transfer checks
the configured publication receipt; account links do not authorize a
personal package, which remains a separate route.

### Explicit catalog source handoff and startup refresh

The catalog owner uses the already established infrastructure, secure config,
effective Smart Edge override/state, restricted catalog and legacy draft
paths, not a second configuration registry. Quiesce every legacy writer
(including the panel VPS CRUD and operator scripts) before capture. The native
binary does not claim that it can verify writer quiescence. It reads a path
selection JSON from stdin with the same keys as the source manifest documented
in `rust/bez-panel-server/tests/disposable_pg/CATALOG-OWNER.md`, but each
descriptor is replaced by the corresponding absolute canonical path.
Use `mode: "external-bootstrap"` with an explicit old draft path, or
`mode: "native-refresh"` with `draft: null`.

    umask 077
    /var/tmp/native-panel/bin/bez-panel-server --capture-catalog-sources < owner-paths.json > candidate-source-manifest.json

The output contains only selected paths and SHA-256 digests or explicit
optional absence. The owner must use a fresh candidate file, verify successful
exit and then atomically replace its approved source manifest, never truncate
the live one. The native capture rereads the paths for digest consistency,
validates the full projection, and emits no secret config fields. It is not a
lock on unrelated legacy writers.

After the controlled external bootstrap and explicit native ownership handoff,
append the approved source manifest to the ordinary native launcher flags:

    /var/tmp/native-panel/start 0 https://panel.example.test \
      --admin-users-pg-env STAGE_ADMIN_DB \
      --service-catalog-plan-manifest /var/tmp/catalog-generation.json \
      --service-catalog-source-manifest /var/tmp/approved-source-manifest.json

This startup refresh is native-only (no Node, no runtime auto-discovery of
secrets, no replay of external bootstrap). It admits the whole redacted
generation under the native writer lock and preserves the exact current draft.
A stale source digest or incompatible owner prevents the listener from
starting. A later source update needs a newly approved coherent observation;
the owner may explicitly publish it with the native publication command.
Never re-enable a legacy writer while the native owner is active.

## Controlled legacy catalog writer fence (isolated acceptance)

The optional native handoff commands use the canonical legacy draft path
(`VPN_PANEL_SERVICE_CATALOG` or the legacy package's `data/service-catalog.json`)
and the same approved generation manifest. They do not stop services or deploy.
Do not enable the fence on production until all legacy packages that might
write this draft are upgraded to the transitional guard and incompatible
runtime routes have been migrated. An older unfenced binary cannot be made
safe merely by creating a marker; stop and disable it separately.

Under a controlled, quiescent configuration update:

1. With the generation manifest still schema 1 (external), use
   `bez-panel-server --fence-legacy-catalog ABS_LEGACY_DRAFT ABS_GENERATION_MANIFEST`.
   The marker is durable, binds the chosen manifest/generation and current
   draft, and blocks updated legacy saves and startup. The native command and
   the legacy writer share a short-lived exclusive mkdir lock. Stale locks
   fail closed; never remove one without verifying its owner is inactive.
2. Capture and publish the approved external-bootstrap source manifest using
   the existing native commands. Confirm the full redacted generation.
3. `bez-panel-server --activate-catalog-fence ABS_LEGACY_DRAFT ABS_GENERATION_MANIFEST`
   compares the complete saved draft (including confirmed absence) against
   the generation under the normal generation lock and atomically changes
   the manifest to schema 2 native. This is not a manual manifest edit.
4. Capture native-refresh sources with draft:null, and append
   `--catalog-legacy-owner-path ABS_LEGACY_DRAFT` after the existing explicit
   `--service-catalog-source-manifest FILE` startup argument. Native startup
   verifies the durable bound marker before connecting to the runtime DB;
   source freshness/admission remains the existing native gate.

For an interrupted handoff before the draft diverges, use the same installed
binary `--rollback-catalog-fence ABS_LEGACY_DRAFT ABS_GENERATION_MANIFEST`.
It reverts native ownership under the generation lock before removing the
legacy fence; existing native writers then reject the external manifest.
Rollback after a native edit rejects and requires a separately approved
reverse migration, not a stale legacy draft. A crash during a marker or
manifest write can leave a fail-closed fence; reconcile the actual marker,
manifest and draft before retrying. Never restart an old unguarded package
or manually bypass the marker.

This is a draft-writer handoff, not a production Node cutover. The staged
native package still exposes only explicitly admitted implemented routes.
The disposable HTTP gate with `--source-start --legacy-fence --legacy-tsx`
uses an actual legacy writer/restart probe, native capture/bootstrap,
generation handoff, authenticated HTTP POST-to-GET, stale-writer rejection
and rollback on interrupted activation; no production DB or service changes.

## Explicit native Smart DNS admin page (isolated acceptance)

For the complete read-side admin page, use source selection schemaVersion 2
with the same six canonical source paths and one additional
`adminDisplayOutput` selection. This is null when no nonempty last-action
output exists; otherwise it is an owner-only file containing exactly
`{"output":"approved sanitized display text"}`. Capture binds this file's
digest alongside the existing infrastructure, secure, overrides, edge state,
restricted catalog and draft. A nonempty raw action output cannot be copied
automatically. Source selection/receipt schemaVersion 1 remains unchanged.

The native producer derives only fields actually rendered in the old
authenticated page, including the canonical Smart Edge target display,
restricted-service public lanes from the existing VPS registry, and control
CIDRs from the same infrastructure observation. It publishes these in the
same owner-only generation envelope (schemaVersion 2) as the current draft
and capabilities. No SSH key/password/passphrase or arbitrary secure
configuration fields are included. Generic external `--publish-catalog-generation`
still accepts only the redacted schemaVersion 1 preview. Native draft saves
retain the admitted admin display metadata under the same generation lock.

The page requires explicit native catalog source refresh and the controlled
legacy-owner fence, plus the same Smart DNS delivery manifest already used by
the check/delivery API. After `--catalog-legacy-owner-path ABS_LEGACY_DRAFT`,
append `--smart-dns-page-manifest ABS_PAGE_MANIFEST` with exactly:

    {"schemaVersion":1,"geoDirectory":"/absolute/approved/geo",
     "restrictedStatusFile":"/absolute/approved/restricted-services-status.json"}

No default file paths, raw configuration discovery or external probes are
added. Before binding, startup rejects a missing/inconsistent generation
display. After administrator admission each page reads one complete current
generation, the existing explicit policy reader, and the two approved runtime
observations. Missing restricted status is no measurement; malformed status
produces the existing warning. Canonical ISO timestamp/HTTPS syntax is
validated; ambiguous noncanonical timestamps and credential-bearing URLs
fail closed. The actual controls are still subject to their own native
endpoint/authority migration; this mount certifies only the read-side page,
not all actions it displays.

The disposable `catalog_owner_http.py --source-start --legacy-fence
--page-start --legacy-tsx ABS_TSX` acceptance uses actual Node oracle HTML
with the identical observation clock, native startup and current draft
after POST, query/error/notice handling, missing and malformed status,
and an inconsistent generation (fail closed). Production remains unchanged.

### Canonical redacted VPS roster, source/generation schema v3

The optional source capture schema 3 uses the same explicit fields and owned,
digest-verified secure/infrastructure inputs as schema 2. Only canonical
source capture/publication projects schema 3; generic observation publication
still accepts only schema 1. Its generation adds `vpsRoster` with
`secureSha256` (the exact observed protected source digest) and ordered rows
containing **only** `id, host, port, username, label`. The v2 adminDisplay
shape stays unchanged. No raw secure value or SSH credential is published.
The strict admitted subset rejects duplicates, unsafe host/user/id, invalid or
noncanonical ports, malformed rows and extra generation fields; exact legacy
singleton migration is observed without editing secure config. This private
roster generation is consumed under the existing whole-generation validator,
not an independent target registry or a credential-bearing VPS response.

Native draft save and source refresh retain the same pinned directory lock.
Source refresh preserves the latest admitted draft; authenticated draft POST
preserves the other generation fields. Existing legacy fence/activation and
rollback constraints remain. **Previous v2 binaries do not consume v3.**
To roll back a v3 candidate to a v2 package, stop the candidate, use the *new*
qualified source capture/publisher in native-refresh mode with source schema 2
and the same approved current inputs, verify the draft/revision is unchanged,
then boot the old exact package with the v2 source manifest. Do not remove the
legacy owner fence or restore a stale legacy draft. Paired installed package
fixture verifies prior v3 rejection, explicit v2 downgrade and prior boot,
then v3 re-upgrade with the same draft. Known VPS IDs still require the real
authorized live SSH/engine owner for the legacy management page and routes;
the roster alone does not qualify those methods or a production startup switch.

### Explicit production preflight (not a production boot switch)

The existing installed candidate entry point is unchanged. For a requested desktop
client release, `start --production-readiness CLIENT_VERSION` prints a typed
source inventory and exits nonzero while any production admission is unqualified.
`start --production CLIENT_VERSION ...` deliberately refuses before reading
startup config or listening; it cannot fall through to candidate mode. A source
inventory is not an installed-runtime route receipt. Conditional native admin and
fixture-only admin coverage are counted separately from production qualification;
all routes remain production-unqualified. HEAD generated by legacy Fastify GETs and
the separately configured LAN listener require explicit runtime acceptance.
The staging script rejects stale source digest or client version observations.
Regenerate the inventory with the pinned local TypeScript dependency:
`npx --no-install tsx scripts/native-production-inventory.ts`. Review any actual
route and ownership changes before updating the embedded inventory or coverage.
The source version is 1.4.3, not proof of a 1.4.4 release.
