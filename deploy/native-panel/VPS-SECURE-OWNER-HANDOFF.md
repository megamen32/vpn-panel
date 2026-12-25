# VPS CRUD: protected secure configuration owner handoff (not activated)

Source inspected: private release candidate `0f5f8d60d9f98c6618064721b1054893d00a0b5d`.
No deployed files/services were inspected or changed. The companion
`vps_config_owner_decision.rs` is a pure, dormant decision module with synthetic
JSON fixtures; it deliberately has no IO or HTTP registration. The existing native binary now
provides a redacted stdin-only read-only preview; there is still no file writer
or claim that the native panel owns the live configuration.

## Existing HTTP and startup contracts

`src/server.ts:467-484,2303-2326,2383-2416`: all three
`/api/admin/vps/config` methods first require the authenticated admin.
For typed valid JSON payloads:

- POST requires nonempty host and label (400 otherwise); ID is the lowercased
  host with every non-ASCII-letter/digit/hyphen UTF-16 code unit replaced by
  hyphen. Duplicate ID is 400. Port 0/omitted defaults to 22, empty/omitted
  username to root, omitted credentials to empty, passphrase always empty.
  Response is 200 with ok and ID.
- PUT requires ID (400), unknown ID is 404; ID never changes on host change.
  Empty/omitted label, host, username or zero/omitted port retain the old values.
  Explicit empty password/private_key clears them; omission retains them.
  Passphrase, unknown fields and other VPS rows remain untouched. Returns ok.
- DELETE requires ID (400), unknown ID is 404, deleting the last VPS is 400.
  Otherwise removes that row and returns ok.
- Startup legacy migration runs only when vps_list is empty and vps.host is
  nonempty, deriving the ID and copying legacy credentials/passphrase, with
  schema defaults and empty-label fallback. Do not expose this as HTTP.

Node currently loads secure once, parses with Zod (defaults, coercions,
unknown-field removal and deployment-disabled retired endpoints), mutates the
in-memory list and writes the entire effective object with writeFile. The pure
native plan instead operates on the original JSON value, splices only the
vps_list subtree, preserves semantic raw values/unknown fields outside the
explicit edit, and never returns credentials in the HTTP response. Existing
ambiguous IDs, malformed types and uncommon unsafe coercions fail closed; this
is deliberately a typed valid subset, not bug-for-bug compatibility of malformed
unvalidated bodies. Revision data never goes in the normal response.
A byte-preserving raw parser/duplicate-key and numeric fidelity validation at
the future IO edge is still required; Value equality does not prove original
whitespace/order preservation or lossless handling of duplicate JSON keys.

## Confirmed direct writer paths (source only, not runtime activation)

| Writer | Current effect | Required conversion |
|---|---|---|
| src/server.ts: saveSecureConfig, startup migration, POST/PUT/DELETE | In-place whole parsed-object write from long-lived state | Delegate all three writes and migration to one owner; do not write from cached state. Read fresh generation or restart qualified read-only consumers after commit. |
| src/cli/migrate-regional-relays.ts:376-397 | Backup, pending file, rename to secureConfigPath | Owner transaction with expected raw digest, protected backup/readback; no independent rename. |
| scripts/reconcile-vps-registry.mjs:61,97-103 | Reads config, backup/pending, rename | Typed owner change request; preserve untouched nodes/unknowns. |
| scripts/register-vpn-fleet.py:7,36-46 | Candidate and os.replace | Owner registration patch, compare expected source revision. |
| scripts/repair-de-h2-mobile-fingerprint.py:21,49-60 | Backup and os.replace | Owner fingerprint-only patch with expected source revision. |
| scripts/rollout-regional-hy2.py:33,127-145 | Apply/rollback installs both secure and other canonical config | Owner handles protected-file step in explicit multi-file recovery transaction with CAS and receipts. |
| scripts/deploy-reality-443.sh:29,436-450,470-481 | Direct in-place edit and rollback of secure | Owner scoped route patch and guarded rollback, never open protected config for write. |
| scripts/enable-fi-tailnet-autoheal.py:27,239-266 | Multiple PATHS including secure; replacement and rollback | Owner protected-file step, verified same-source CAS and recoverable multi-file state. |
| scripts/tailscale-autoheal-live.py:29,164-208 | Separate fcntl lock, compare hashes and edit/rollback XRAY + secure | Use canonical owner/lock for secure; coordinate XRAY with one ordered recoverable workflow. Existing local lock alone is insufficient. |
| .agents/tasks/20261108-vpn-us-restore/us-tcp-rollout.py:190-263 | Historical task apply/rollback touches SECURE | Audit any operational invocation; migrate or fence direct mutation before activation. |
| .agents/tasks/20261108-vusa-hy2-cdn/deploy-publication.py:88-129 | Historical publication apply/rollback stores SECURE | Audit any operational invocation; migrate or fence direct mutation before activation. |

Also inspected tracked secure-path references in scripts/deploy-haos-transparent-smart-edge.sh,
scripts/deploy-server44-lan-smart-edge.sh, scripts/smart-edge-deploy.mjs,
scripts/deploy-vpn-endpoint-health.sh, src/cli/_gen-*-config.ts,
src/cli/migrate.ts, src/cli/render-haos-finland-transport.ts,
src/cli/render-haos-regional-autoheal.ts, src/cli/render-lan-smart-edge.ts,
src/cli/render-vpn-test-plan.ts, src/cli/validate-xray-routing.ts,
src/cli/write-xray-relay-config.ts, src/config.ts and src/router-desync.ts.
No direct secure-config replacement was established there; they read settings or
write another declared output. Before handoff, check actual service/timer/operator
invocations and reject output aliases targeting protected config. Do not infer
that historical scripts are active or that this source grep proves there are no
other deployed/external writers.

## Handoff checklist (future, requires approved activation)

1. Define exactly one authorized owner for protected secure.json. Verify actual
   services, timers, scripts/aliases and outstanding jobs. Migrate each direct
   mutation above through that owner's bounded typed/CAS operation; stop or
   fence the old direct-write paths only during approved handoff. No dual writer.
2. One canonical non-replaced lock scoped to the protected file, not to the
   current inode (atomic rename changes inode). Under this lock, re-read exact raw
   bytes, verify ordinary path/no unsafe aliases, owner/mode (no group/world
   access), and SHA-256 against the request/preimage. Reject stale or unknown
   ownership. Only then construct VerifiedNativeExclusive evidence, never solely
   from a UI flag, a successful GET, or the presence of a native binary.
3. Validate lossless input (reject duplicate keys, invalid schema/coercions and
   any unsupported representation), produce the pure plan, retain unchanged
   protected values and unknown fields. Before commit re-check owner and exact
   raw source revision under the same lock, consume the plan once. If stale,
   reject 409, do not merge against an implicitly newer snapshot.
4. Future effect adapter creates a private exclusive same-directory candidate,
   preserves required owner/mode, validates candidate and writes/fsyncs it,
   atomically renames then fsyncs parent and read-backs exact expected digest.
   Never store raw secrets in logs/HTTP/CLI arguments or public generation
   manifests. Protect any backup and rollback requires exact expected post-image
   and owner; reject stale rollback. For multi-file operators use explicit
   recoverable sequencing/receipts, not a fictional atomic multi-file rename.
5. Native HTTP route registration requires authenticated admin and validated
   origin/CSRF under existing native admin policy, plus verified opt-in owner.
   Keep the existing request/response semantics for valid typed JSON. A native
   mutation must not start running before the writer handoff; legacy readers must
   not serve stale in-memory VPS/config data after handoff. Refresh/reload and
   republish the coherent catalog generation under its existing owner protocol
   after the protected-source mutation, preserving its draft and manifest CAS.
6. In a disposable stage, prove old path denies direct writes after handoff,
   all new mutations and representative converted operator apply/rollback run
   through the single owner, concurrent stale CAS loses, no data is dropped,
   candidate crash/failure and rollback preserve expected revision and mode,
   auth/CSRF deny, and real readers consume the new exact generation. Only then
   consider production cutover. Production mutation or writer quiescence has not
   been performed by this draft.
Tests use only synthetic data. The revision is an owner-attested raw-byte digest
input; this pure module cannot assert exclusivity, perform filesystem CAS, or
certify a native HTTP route or production ownership.

## Read-only native preview

The existing binary accepts `bez-panel-server --plan-vps-config` with exactly
one JSON envelope from stdin (up to 1 MiB), without any path or listener:

```json
{"schemaVersion":1,"ownerMode":"hypothetical-native-exclusive","expectedRevision":"64a6410281794f74e6dc497df264448b1cdf34eb7bd8e45f3e02e1ce1eac3d8e","change":"create","secureConfigJson":"{\"vps_list\":[]}","request":{"host":"fixture.example","label":"Fixture"}}
```

Generate expectedRevision as the SHA-256 of the exact UTF-8 bytes of
secureConfigJson (the inner JSON string), not a reserialized document. The
binary computes the observed digest itself and never trusts a provided
observed revision. Use only a synthetic fixture for standalone preview; do not
copy protected data into shell arguments or logs. Change values are create,
update, delete, migrateLegacy. The legacy-or-unknown marker is denied. A
hypothetical-native-exclusive marker only previews a decision; it does not
create VerifiedNativeExclusive evidence, acquire an owner lease, or return a
candidate. The output contains status, ok, wouldChange, readOnly=true,
ownershipVerified=false and an optional static error. It never echoes config,
host-derived ID, digest, request, or credentials. Rejection exits nonzero,
while a hypothetical accepted decision exits zero. It is not a live admin
authorization or a writer command. Malformed input fails closed; this preview
does not certify a lossless raw-file parser or secure-file ownership.

## Disposable native transaction acceptance (no production entry point)

The Linux integration target `secure_config_transaction` now calls the existing
VPS CRUD/startup migration decision directly in a fresh private directory
created by mkdtemp. It cannot open a caller-provided root or create a lease
from a marker. The canonical library module exposes only this fixture API;
there is no native server CLI/HTTP registration or production write admission.
The live Node and operator writer paths are unchanged.

The filesystem boundary uses the held parent directory inode as the lock
object (shared internal flock helper also used by the existing catalog
generation publisher; not the replaceable secure.json inode). The publisher
keeps its existing 5-second timeout and 20-ms retry; the fixture uses 2s/10ms. Each contender independently reopens
that pinned directory, acquires a bounded exclusive lock, verifies private
regular 0600 files with one link and the effective uid, then reads bounded
raw bytes and checks the expected SHA-256. A strict JSON span pass rejects
duplicate decoded keys including nested unknown objects. The pure VPS plan
splices only its array: other root bytes and unchanged retained row values
(including number spelling and string escapes) stay exact. Changed/new
fields and array delimiters can be serialized anew. No-op retains all bytes.
Invalid/oversized/nonrepresentable JSON is rejected rather than normalized.

The candidate is created exclusively in the pinned directory, fsynced, CAS
checked again, atomically renamed, directory-fsynced and readback compared.
An unknown existing pending file is not clobbered or deleted. After rename,
any fsync/readback error is durability-unknown, not success or a retry
authorization. Guarded rollback consumes an in-memory preimage receipt bound
to the original directory and the expected exact post-image; it reuses the
same transaction and never overwrites a different revision. It is not a
durable journal: on process crash the receipt is not recoverable. A real
owner needs a protected durable receipt and explicit pending-file recovery.

This uses advisory locking only and proves no owner for the live protected
config. Before production entry, ensure every writer uses the same canonical
directory and lock object, verify external admission/old-writer fencing,
and define lock order between protected source mutation and catalog
generation/draft publication if these are distinct directories. Directory
lock here is not a claim that the directories are currently identical.
Digest CAS also does not distinguish an exact-byte ABA; a stricter generation
requirement must be supplied by the production owner protocol. No real
credential or file is used by these tests.

### Disposable linked receipt (not production authority)

The protected-file journal now has a fixture-only `LinkedFixture` that creates
two private directories itself. It holds the secure lock before any catalog
operation. A secure-byte commit creates a new monotonic cursor and invalidates
the dependent generation proof; it does not claim simultaneous atomicity of
multiple files. Readiness is false while the exact v3 source refresh is pending.
The native publisher's actual directory lock guards the old or expected new
non-draft dependency digest and preserves the latest independent draft. The
readiness proof is bound to the fixture epoch, exact secure version, catalog
directory identity and admitted full dependent projection (only the independent
draft is excluded). Previous proof must also match the journal preimage.
Recovery may reconcile an already-published exact postimage without rewriting
the generation. Unknown proof pending bytes, foreign projection, or stale
cursor are refused. Rollback requires linked readiness and creates another
cursor requiring verified refresh. The tests use synthetic sources, not a
production path; none of the eleven legacy writers is thereby admitted or
fenced. There is still no production secure writer or authorized VPS live probe.

### Disposable compatibility-fence bridge (not a deployed legacy guard)

`LegacyFenceFixture` and `src/secure-owner-fence.ts` now qualify the shared
protocol against the actual Node process in a fresh private Linux fixture.
The Node bridge only admits the internally created fixed
`/tmp/bezvpn-legacy-fence-XXXXXX/secure.json` path. It is not imported by the
live server. A single fixed sibling mkdir lease is acquired before observing or
writing bytes; the native fixture acquires that lease before its existing
directory flock. Lease owner record binds the protected directory identity,
boot ID, process ID and kernel start ticks, nonce, exact pre/post digest, and is
fsynced. Legacy candidate fsync/rename/parent sync/readback are protected by
the lease; an uncertain mutation leaves the receipt held. Recovery requires
an exact observed stale-process receipt and the same pre/post bytes (PID
alone or age is insufficient). Unexpected lease entries, unknown candidate,
missing/unsafe or substituted paths and changed receipts deny recovery before
cleanup. No stale-time deletion. A native activation creates the protected
journal and native marker under both locks; the legacy test writer and restart
check deny the marker. Unchanged activation may be rolled back; a diverged
native cursor is refused. Interrupted native transition with an incomplete
marker/journal or unknown native lease remains held for explicit recovery;
there is no generic recovery command for that state.

The Rust tests invoke the actual Node fixture process, not a mock. Set
`BEZ_LEGACY_BRIDGE_TSX` to the installed tsx loader module (e.g. the local
node_modules/tsx/dist/loader.mjs) when running `secure_legacy_fence` with explicit `legacy-node-fixture-tests` feature.
The tests kill only their own Node processes at before-candidate, durable
candidate and post-rename/readback boundaries and then prove exact recovery,
concurrent legacy/native admission, rollback and old-restart denial.
No central live Node save, CLI/operator script or production file has been
converted by this fixture. Before activating any real native marker, the
eleven direct writer paths above and actual deployed invocations must be
individually fenced/converted, the old reader stopped and observed quiescent,
and the actual protected source owner explicitly admitted. The legacy bridge
must be qualified against that canonical path, not infer authority from a
fixture path or from this test result.

### Central legacy writer fixture adapter

The actual legacy Node startup and three existing VPS config routes now have
an explicit **disposable-only** `VPN_PANEL_LEGACY_SECURE_FIXTURE=1` path.
It rejects any real configured path and verifies the fixture owner before
creating the database pool. Default Node startup and valid default VPS
handler behavior remain unchanged (paired oracle against exact 5001918).
The adapter reads the exact bounded protected bytes and derives both the
normalized legacy config and its byte revision. A synchronous proposed VPS
mutation edits a clone; only changed known fields are spliced into the original
source, preserving unknown fields and lexical values such as large numbers and
escaped secret strings. Duplicate keys/IDs and any change outside the typed
VPS list are denied. Exact-byte CAS under the shared compatibility lease
publishes the in-memory view only after fsync/rename/readback; no-op does not
replace the inode. Stale or fenced writes return 409 in fixture mode, and
authenticated same-origin admission precedes any owner mutation. Actual
extracted Node handlers, Fastify JSON injection and a real isolated Node
startup refusal are tested without production DB or service access. The
remaining direct CLI/operator writers are unchanged and the fixture flag is
not production ownership permission. Source route inventory digest was
regenerated with identical method/path/listener entries.

Run the fixture tests with the tracked example infrastructure config only:
`VPN_PANEL_INFRA_CONFIG="$PWD/config/infrastructure.example.json" BEZ_LEGACY_BRIDGE_TSX="$PWD/node_modules/tsx/dist/loader.mjs" npx --no-install tsx --test tests/secure-owner-adapter.test.ts tests/secure-owner-server-fixture.test.ts`.
The historical default compatibility oracle can be rerun with
`npx --no-install tsx scripts/native-legacy-secure-default-oracle.ts`
when the exact 5001918 source commit is available locally.

### Registry operator fixture bridge

`scripts/reconcile-vps-registry.mjs` now has the same explicit disposable
fixture flag. It checks the fixed owner root and source identity before invoking
even the planner; --restart is rejected before effects in this fixture path.
Dry-run remains read-only. The exact protected source revision is captured;
only the existing managed endpoint address, port, SNI, query.sni and exit VPS
values are patched into the raw source. All unrelated nodes and unknown
query/row/root lexemes remain byte-preserved. The shared legacy lease performs
exact CAS and creates a 0600 digest-named preimage backup under the same lock.
Unknown existing backup is refused and held, not overwritten.
`--fixture-rollback=BACKUP_SHA,EXPECTED_POST_SHA` is available only in the
disposable mode, reads the exact protected digest backup, and reuses CAS;
a changed postimage is refused. No service restart, production path, network
operation or deployed writer was exercised. The default script retains its
old dry-run/apply output and applied bytes/backup behavior, compared against
actual prior source 45d6d90.

The registry fixture tests run normally with installed local Node dependencies
on Linux and use only synthetic fleet/secure inputs. A paired test also
executes `vps_registry_plan_fixture`, which calls the exact existing
`bez-domain::vps_reconcile::render` through the same bounded stdin contract
as bez-plan. This is a fixture adapter, not the actual released planner
executable. The real locked bez-plan workspace still needs its missing offline
dependency closure (clap and libc 0.2.191 were not cached on the fixture host).
No lockfile or dependency download was performed for that workspace.

For explicit cross-runtime Rust acceptance, enable
`legacy-node-fixture-tests` in addition to the native feature set. Ordinary
Rust-only builds/tests do not require a hidden Node installation; the explicit
feature runs the real Node fixture processes and fails if the local loader is
unavailable. The local loader is resolved from node_modules unless the fixture
environment overrides it. The standalone `subscription-pg-sqlx` feature has
also been qualified with its previously missing declared hex dependency; the
full native stage still uses the canonical native features.

### Fingerprint operator fixture bridge

The existing Python DE H2 fingerprint operator has an explicitly disposable
fixture mode, using the same fixed owner root and shared native/legacy lease.
The Rust fixture example reviews exact input bytes, patches only the single
approved `query.fp` string span, and applies via revision-bound CAS with a
protected digest backup. Unchanged Firefox input is not rewritten. Rollback
requires the exact observed postimage and a verified preimage that produces
that postimage under the same pure patch. Unknown backups, stale revisions,
duplicate keys/targets, unqualified paths and owner markers are refused.
No fixture operation runs an activation command. The default operator retains
its existing behavior and is not authorized by the fixture lease. The fixture
example is deliberately not installed in the native production package.

Run the actual disposable Python acceptance using
`cargo build --locked --features subscription-pg-sqlx,legacy-node-fixture-tests --example secure_fingerprint_operator_fixture`
from rust/bez-panel-server and pass that exact example binary path to
`python3 scripts/tests/native-fingerprint-operator.py` from the repository root.
The test includes actual prior/default script parity using local commit 7be586e.

The planned Linux CI, after its existing ordinary npm test run, now binds the
same locked bez-plan executable it already builds to the focused registry
fixture. The gate checks the absolute executable path and logs source/run and
planner digest only after the actual fixture succeeds and the digest is
unchanged. This is a future public CI acceptance gate, not evidence that the
full planner already ran on the local offline host.

### Fleet registration operator fixture bridge

The actual `register-vpn-fleet.py` entrypoint now admits the explicit
disposable fixture mode before reading any registry or the historical real
SSH-key path. The default operator behavior is unchanged. The native fixture
reads only fixed mode0600 `fleet.fixture.json` and `fleet-key.fixture`
relative to the private pinned owner directory: TEST-NET IPv4, .invalid
names, and a single literal noncredential sentinel, never a real registry
or key. Existing FI identity is preserved or a synthetic-key FI entry added.
Endpoint registry insertion order and legacy managed field updates are
preserved, as are unrelated lexical bytes. The exact candidate digest is
bound across review and apply, so changed auxiliary inputs cannot silently
alter the proposal. Shared lease, digest backup, no-op and guarded rollback
reuse the fingerprint fixture transaction. The native executable is an
explicit fixture example, not installed or authorized for production.
The actual prior/default operator is compared only on a fixture with FI
already present, avoiding the hardcoded SSH-key path. Missing FI is tested
only through the native synthetic key adapter. No network/restart/DB effect.

Run `cargo build --locked --features subscription-pg-sqlx,legacy-node-fixture-tests --example secure_fleet_operator_fixture`
from rust/bez-panel-server and
`python3 scripts/tests/native-register-fleet-operator.py <exact-example-binary>`
from the repository root.
