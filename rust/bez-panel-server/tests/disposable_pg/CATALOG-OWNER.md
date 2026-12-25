# Native catalog draft owner (isolated candidate)

Run the real listener fixture with the exact native panel binary:

    python3 rust/bez-panel-server/tests/disposable_pg/catalog_owner_http.py \
      --binary /absolute/path/to/bez-panel-server --pg-bin /usr/lib/postgresql/18/bin

The fixture creates a private Unix-socket-only PostgreSQL instance and a scoped
SELECT-only admin actor, starts an ephemeral loopback listener, and tests
external-owner denial, admin/session rules, same-origin CSRF, form encoding,
303 save, 409 conflict, POST-to-GET visibility, and manifest path pinning.
It never uses panel runtime database or network configuration.

The schema-1 preview manifest stays read-only. An explicit schema-2 manifest
`{"schemaVersion":2,"generation":"generation.json","draftOwner":"native"}`
selects the native writer; the same startup manifest binds preview and writer to
one generation basename. The native operation requires an existing admitted
generation. The external producer must be stopped before changing ownership.
Subsequent native-mode source refreshes supply `draft:null`; the native
publisher preserves the persisted draft under the shared lock. Publication
failure must be handled fail-closed by the owning deployment.

This is not a production cutover. The authoritative redacted source producer
and coordinated live handoff are still required; do not activate this manifest
against production until those are qualified.

## Approved source observation

The Linux native package also accepts
`bin/bez-panel-server --publish-catalog-sources ABS_GENERATION_MANIFEST ABS_SOURCE_MANIFEST`.
The source manifest is an owner-only file with schemaVersion 1 and mode
`external-bootstrap` or `native-refresh`. Its remaining fields are
`infrastructure`, `secure`, `overrides`, `edgeState`, `restrictedCatalog`, and
`draft`. Each source descriptor is an absolute canonical path and a lowercase
SHA-256 digest of the exact approved JSON bytes; optional missing files are
represented by an explicitly expected null digest (ENOENT only). The two protected
inputs, infrastructure and secure, must exist and have owner-only permissions.
All files are pinned regular owner-controlled single-link files. No raw
registry hosts, credentials or edge diagnostic output is included in the
generation. Unexpected inputs, permission errors, changed digests and unsupported
configuration shapes reject without fallback or changing the published generation.

The existing configuration owner must prepare the manifest from one coherent
configuration update. For bootstrap, capture the old draft (including confirmed
absence) only after stopping its writer. First publish under external ownership.
Verify the exact reader/installation, and only then, with separate deployment
approval, switch the manifest to schemaVersion 2 and draftOwner native. Native
refresh requires draft:null and retains the current draft under its writer's
same lock. Never re-enable the old writer while native ownership is active.
This interface does not itself stop services, grant access, alter routes,
capture production config or authorize changing the installed launcher.

`tests/service-catalog-source-parity.mjs` uses only synthetic inputs and the
existing Node configuration reader as an oracle. Pass the staged package binary
to verify equivalent public projections and fail-closed admission.
`catalog_owner_http.py --binary BUNDLE/bin/bez-panel-server --launcher BUNDLE/start
--pg-bin ABS_PG_BIN` tests the packaged launcher and real loopback HTTP using
a disposable Unix-socket-only database.
