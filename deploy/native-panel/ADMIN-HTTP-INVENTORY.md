# Native admin HTTP route inventory

Baseline **0f5f8d60d9f98c6618064721b1054893d00a0b5d**, Node src/server.ts, literal registered GET/POST/PUT/PATCH/DELETE /admin and /api/admin paths, excluding implicit HEAD and non-admin routes. 93 method/path pairs. Six exact ordinary native startup routes are conditionally mounted; test-only/candidate routes are not counted. No production service switch.

The Rust /admin/smart-dns implementation is candidate-only (no main.rs mount), and the native user overview lives at /candidate/admin/users/:id/overview, not the Node route. Native route presence does not establish full wire or deployment parity.

## Dashboard (1)

Composition of existing owner reads; not a new independent authority.

| Method | Path | Baseline native installed mount |
|---|---|---|
| GET | `/admin` | Missing |

## Routing policy and catalog (16)

Existing policy, delivery and catalog owners; native catalog writer only explicit schema2; actions need trusted worker ownership.

| Method | Path | Baseline native installed mount |
|---|---|---|
| GET | `/api/admin/geo-auto/status` | Missing |
| GET | `/admin/smart-dns` | Missing |
| GET | `/admin/xray-policy` | Missing |
| POST | `/api/admin/smart-dns/policy` | Missing |
| GET | `/api/admin/smart-dns/delivery` | Conditional |
| POST | `/api/admin/smart-dns/apply` | Missing |
| POST | `/api/admin/xray-policy` | Missing |
| POST | `/api/admin/smart-dns/quick-vpn-route` | Missing |
| GET | `/api/admin/service-catalog/plan` | Conditional |
| POST | `/api/admin/service-catalog` | Conditional |
| GET | `/api/admin/smart-dns/check` | Missing |
| POST | `/api/admin/smart-edge/:action` | Missing |
| GET | `/api/admin/smart-edge` | Missing |
| GET | `/admin/smart-dns/allowlist` | Missing |
| POST | `/api/admin/smart-dns/allowlist/add` | Missing |
| POST | `/api/admin/smart-dns/allowlist/remove` | Missing |

## Health and probes (12)

Existing endpoint-health database and probe runner; do not broaden service/network permissions.

| Method | Path | Baseline native installed mount |
|---|---|---|
| GET | `/admin/endpoints` | Missing |
| GET | `/api/admin/endpoint-health` | Conditional |
| POST | `/api/admin/endpoint-health` | Missing |
| PATCH | `/api/admin/endpoint-health/targets/:targetId` | Missing |
| POST | `/api/admin/endpoint-health/check` | Missing |
| GET | `/api/admin/endpoint-health/check/status` | Missing |
| POST | `/api/admin/endpoint-health/benchmark` | Missing |
| GET | `/api/admin/endpoint-health/benchmark/status` | Missing |
| POST | `/api/admin/probe/run` | Missing |
| GET | `/api/admin/probe/status` | Missing |
| GET | `/api/admin/probe/logs` | Missing |
| GET | `/api/admin/probe/results` | Missing |

## Telemetry (5)

Existing telemetry PostgreSQL tables; artifact roots are separate file authority. Ingestion retains existing bearer contract.

| Method | Path | Baseline native installed mount |
|---|---|---|
| GET | `/admin/tests` | Missing |
| GET | `/api/admin/vpn-tests/runs` | Missing |
| GET | `/api/admin/vpn-tests/runs/:runId` | Missing |
| GET | `/api/admin/vpn-tests/endpoints/:endpointId/summary` | Missing |
| GET | `/api/admin/vpn-tests/runs/:runId/artifact` | Missing |

## Account administration (15)

Existing account/session/profile DB and narrowly admitted roles; separate mutation authority.

| Method | Path | Baseline native installed mount |
|---|---|---|
| GET | `/admin/users/:id` | Missing |
| POST | `/api/admin/login` | Conditional |
| GET | `/api/admin/users` | Conditional |
| POST | `/api/admin/users` | Missing |
| POST | `/api/admin/users/:id/smart-dns/generate` | Missing |
| POST | `/api/admin/users/:id/smart-dns/toggle` | Missing |
| POST | `/api/admin/users/:id/routing/toggle` | Missing |
| POST | `/api/admin/users/:id/update` | Missing |
| PATCH | `/api/admin/users/:id` | Missing |
| DELETE | `/api/admin/users/:id` | Missing |
| POST | `/api/admin/users/:id/rotate-token` | Missing |
| POST | `/api/admin/users/:id/endpoint-scope` | Missing |
| POST | `/api/admin/clients/grant-all` | Missing |
| POST | `/api/admin/clients/grant-working` | Missing |
| GET | `/api/admin/users/:id/links` | Missing |

## Router (5)

Existing router desync worker and cache; mutations require existing remote action authority.

| Method | Path | Baseline native installed mount |
|---|---|---|
| GET | `/admin/network` | Missing |
| GET | `/admin/router/desync` | Missing |
| GET | `/api/admin/router/desync/status` | Missing |
| POST | `/api/admin/router/desync/action` | Missing |
| POST | `/api/admin/router/desync/scope` | Missing |

## Certificate hook (1)

Existing scoped DNS-01 hook credential; never substitute health key.

| Method | Path | Baseline native installed mount |
|---|---|---|
| POST | `/api/admin/cert/sweb` | Missing |

## Happ (9)

Existing Happ API/DB owner and account authorization. Do not copy credentials or grant new production rights.

| Method | Path | Baseline native installed mount |
|---|---|---|
| POST | `/api/admin/users/:id/happ/create-install` | Missing |
| POST | `/api/admin/users/:id/happ/sync-hwids` | Missing |
| POST | `/api/admin/users/:id/happ/hwid/:hwidId/delete` | Missing |
| POST | `/api/admin/users/:id/happ/settings` | Missing |
| POST | `/api/admin/users/:id/happ/push-settings` | Missing |
| POST | `/api/admin/users/:id/happ/push-subscription` | Missing |
| POST | `/api/admin/users/:id/happ/toggle-status` | Missing |
| POST | `/api/admin/users/:id/happ/update-limit` | Missing |
| POST | `/api/admin/happ/sync-all-hwids` | Missing |

## VPS and deployment (29)

Existing secure.json authority + SSH/remote deploy and logs. Node VPS CRUD and operator scripts write the same configuration. See below.

| Method | Path | Baseline native installed mount |
|---|---|---|
| GET | `/admin/vps` | Missing |
| GET | `/api/admin/vps/system` | Missing |
| GET | `/api/admin/vps/xray/status` | Missing |
| GET | `/api/admin/vps/xray/traffic/users` | Missing |
| GET | `/api/admin/vps/xray/traffic/inbounds` | Missing |
| GET | `/api/admin/vps/xray/config` | Missing |
| POST | `/api/admin/vps/xray/config` | Missing |
| POST | `/api/admin/vps/xray/restart` | Missing |
| GET | `/api/admin/vps/xray/logs` | Missing |
| GET | `/api/admin/vps/sing-box/status` | Missing |
| GET | `/api/admin/vps/sing-box/logs` | Missing |
| GET | `/api/admin/vps/xray/preview-config` | Missing |
| POST | `/api/admin/vps/xray/sync-clients` | Missing |
| POST | `/api/admin/vps/xray/reset-stats` | Missing |
| POST | `/api/admin/vps/deploy-server` | Missing |
| GET | `/api/admin/vps/xray/check-update` | Missing |
| POST | `/api/admin/vps/xray/update` | Missing |
| GET | `/api/admin/vps/sing-box/check-update` | Missing |
| POST | `/api/admin/vps/sing-box/update` | Missing |
| POST | `/api/admin/vps/xray/stop` | Missing |
| POST | `/api/admin/vps/xray/start` | Missing |
| GET | `/api/admin/vps/processes` | Missing |
| GET | `/api/admin/vps/connections` | Missing |
| POST | `/api/admin/vps/config` | Missing |
| POST | `/api/admin/deploy/:target` | Missing |
| GET | `/api/admin/deploy/status` | Missing |
| PUT | `/api/admin/vps/config` | Missing |
| DELETE | `/api/admin/vps/config` | Missing |
| GET | `/api/admin/xray-config/:serverId` | Missing |

## VPS/config writer handoff (priority blocker)

Node src/server.ts main() auto-migrates legacy vps and saveSecureConfig writes the canonical secure.json; POST/PUT/DELETE /api/admin/vps/config all mutate that same file. Operator scripts scripts/reconcile-vps-registry.mjs, scripts/register-vpn-fleet.py, scripts/repair-de-h2-mobile-fingerprint.py and scripts/rollout-regional-hy2.py reference the secure configuration. Their live execution/ownership has not been checked. The native catalog source captures an approved digest, not a second authority; it cannot safely introduce a concurrent raw secure.json writer without a shared lease/fence and coherent source refresh. No real files or secrets were read. Before cutover enumerate installed writers, quiesce or migrate them onto the single owner, preserve prior draft/config, qualify rollback and prove the installed runtime from one exact source revision.

## First telemetry slice after baseline

GET /api/admin/vpn-tests/runs and GET /api/admin/vpn-tests/runs/:runId are
implemented by native `vpn_tests_read.rs`, explicitly mounted with
`--vpn-tests-read-pg-env NAME` after existing startup options. Require the
existing admitted admin session reader plus a distinct, already approved
Unix-socket DB role for telemetry. All telemetry queries are read-only
transactions. No grants, migrations, production role setup or telemetry
ingestion changes. Run-detail aggregation, artifacts, and /admin/tests page
remain separate. Qualification uses the staged launcher and a wholly synthetic
database; the Node oracle is test-only and compares full response content,
including timestamps, pagination, ordered events and filter validation.

    python3 -B rust/bez-panel-server/tests/disposable_pg/vpn_tests_http.py \
      --binary BUNDLE/bin/bez-panel-server --launcher BUNDLE/start \
      --pg-bin /usr/lib/postgresql/18/bin --node-oracle NODE_TSX

## Additional telemetry reads

The same explicit telemetry reader admits GET
/api/admin/vpn-tests/endpoints/:endpointId/summary, reusing the existing
PostgreSQL aggregate expressions (reliability, runner failures, latency and
throughput percentiles, grouped matrix) in a read-only repeatable-read
transaction. It does not write or ingest probes.

GET /api/admin/vpn-tests/runs/:runId/artifact is independently enabled by
`--vpn-tests-artifact-root ABS_DIRECTORY` after the telemetry reader flag.
This Linux-only base is the same working-directory authority as the old
`bench-results` and `vpn-testing/results` paths. The old DB path lookup is
preserved, but the file reader deliberately strengthens containment: only
descendants of those two roots, pinned regular single-link owner-controlled
files, no symlinks or special files, and at most 32 MiB. Outside roots returns
403, missing or rejected files 404. This never requires broader production
filesystem access. Existing owner must explicitly qualify the real artifact root;
the production path is not auto-discovered. The full synthetic qualification
uses the previous fixture command with `--full`, including Node summary/matrix
comparison and an artifact symlink rejection.

The /admin/tests HTML is still a separate remaining page composition; it
requires existing endpoint inventory, health, scores, HTTP check targets, test
target owner and the dashboard presentation. Telemetry ingestion remains Node.

## Additional account-admin read

GET /api/admin/users/:id/links now uses the same already-qualified account
reader as /api/user/links (explicit account settings manifest startup). It
admits the enabled, unexpired admin session first; only then resolves the
requested bigint account ID, with PostgreSQL-compatible canonicalization.
No new database privileges, login/password reads, installer generation or
subscription-token modification. Disabled account/client, missing client and
missing enabled token all remain unavailable (404). Ordinary user links
continue selecting the viewer only. The disposable acceptance compares the
admin response byte-for-byte to the existing Node-captured user link wire for
the same synthetic account, verifies a second distinct target and checks
role/expiry denial, HTML redirect and token nonmutation. Bad target IDs fail
closed without reflecting input or SQL errors.

## Additional account-admin mutations (explicit writer)

PATCH /api/admin/users/:id and POST /api/admin/users/:id/update use the
existing pure update DTO, transaction decision and typed PostgreSQL port.
The new `--admin-account-writer-pg-env NAME` is an explicit distinct existing
Unix-socket role, not the login actor or account reader. Startup rejects the
auth role, a superuser/broad role, or a writer that can SELECT password_hash.
No production grants are made by this work.

The unchanged legacy intent is applied under a locked user target: account
fields, client enabled state, private profile replacement and enabled product
backfill in one transaction. Non-user/absent target now fails closed (404)
instead of letting a legacy partial update affect its profiles. JSON PATCH
does not infer enabled from text; the HTML form retains its existing default
and 302 redirect. The shared explicit public-origin/CSRF gate is intentionally
stronger than the old session-only transport. Commit errors are never retried.
Legacy has no optimistic account revision; the transaction lock serializes
the target without inventing a new CAS requirement.

The two fixed bound account-update statements never select an old password
hash: one omits that field, and one assigns the newly generated hash directly.
The Node-compatible scrypt envelope uses a fresh 16-byte random salt,
lowercase hex text as the scrypt salt, and the same 64-byte derived key.
The pure adapter is verified against the existing synthetic Node vectors;
the isolated real HTTP fixture proves no-password update retains the old hash
without SELECT permission, and newly supplied synthetic passwords pass both
the native login and independent Node crypto. FK failure proves atomic rollback.
There is no production writer cutover or real hash read.

    python3 -B rust/bez-panel-server/tests/disposable_pg/admin_account_mutation_http.py \
      --binary BUNDLE/bin/bez-panel-server --launcher BUNDLE/start \
      --pg-bin /usr/lib/postgresql/18/bin --node ABS_NODE

## Additional per-account settings

POST /api/admin/users/:id/endpoint-scope and POST
/api/admin/users/:id/routing/toggle reuse the existing native account writer
only when explicitly enabled by `--admin-account-settings-write` after the
writer environment option. They additionally require the existing writer role
to already have scoped UPDATE permissions on endpoint_scope and routing_enabled;
startup refuses the explicit flag otherwise. No production grant changes.

Both commands require an admitted admin and the shared configured-origin
CSRF gate. A transaction locks an existing role=user account and its VPN
client (disabled records remain valid like Node getUser), updates the single
field, and for scope selection performs the same enabled-endpoint backfill as
Node. It never removes existing profiles. Missing client/non-user fails closed;
the existing routing form redirects, scope JSON returns ok. Backfill failure is
explicitly rolled back. No unrelated token/Happ/password read is required.
The disposable fixture mirrors the actual Node repository updates and compares
scope, routing flag and ordered assigned profiles; it also exercises the
legacy form type, missing privileges, wrong role, disabled target and rollback.

    python3 -B rust/bez-panel-server/tests/disposable_pg/admin_account_mutation_http.py \
      --settings --binary BUNDLE/bin/bez-panel-server --launcher BUNDLE/start \
      --pg-bin /usr/lib/postgresql/18/bin --node ABS_NODE --node-oracle NODE_TSX

## Additional probe-history read

GET /api/admin/probe/results uses the same explicitly admitted artifact
directory as the telemetry reader, and only mounts with the extra
`--probe-results-read` opt-in after `--vpn-tests-artifact-root DIRECTORY`.
It enumerates the established `vpn-testing/results` directory through a
pinned owner directory, opens only direct regular single-link files without
symlinks, skips invalid/unreadable JSON, and preserves Node filename
projection, node filter, order and limit semantics for the qualified ISO
UTC/offset timestamps. Unknown/invalid timestamp strings sort with the zero
sentinel; timezone-less timestamps are not interpreted using an implicit
server timezone. To avoid a false complete result and unbounded scan, more
than 10,000 selected files, a file larger than 2 MiB or 64 MiB total input
rejects the whole projection with a generic error. The prior per-run artifact
read keeps its separate 32 MiB bound. No production logs or payloads are read;
no new database privileges.

The disposable staged acceptance adds `--probes` to the prior telemetry
fixture command. It compares nine exact Node file results including ties,
filter/limit/negative/hex/invalid limits, and checks runtime unauthorized
access, symlink rejection, oversize and missing directory. No test runners,
network calls or probe state are simulated: /probe/run, /probe/status and
/probe/logs remain legacy owners.

## Full test-center score evidence (not a dashboard mount)

The native subscription ranker and dashboard evidence now share the single
existing SCORE_SQL read and endpoint_score formula. The full row retains
passed, effective observations, endpoint failures, runner errors, Telegram
median/p95, final score, nullable evidence and original SQL ordering. No new
DB permissions or endpoints were registered. Node capture from the exact
disposable PostgreSQL fixture is retained in full-scores-legacy.json, with
capture-full-scores.mjs for reproduction while Node is present. The same
fixture gates the actual native subscription, Happ and mobileconfig HTTP
consumers. The /admin/tests page, live action owner and test-plan authority
are still separate incomplete migration work; no inert UI is substituted.

## Test-plan projection and runner handoff

The existing Node test-plan projection and selected-target admission are
available through a pure Rust module plus an explicit read-only inspector:
`bez-panel-server --inspect-admin-test-plan < fixture.json` (input object
contains `plan` and optional `targets`). It consumes caller-provided bytes
only, bounded to 1 MiB, rejects malformed plans without echoing errors and
projects only the legacy known UI fields. Optional non-boolean enabled
values are omitted; disabled/unknown target ordering and duplicates are
preserved. Unsafe JS integers are refused. This command is *not* an action
runner, remote transport or authenticated HTTP route; it opens no file,
network, credential or DB authority. The dashboard must eventually read a
single pinned canonical test-plan snapshot used by the same runner owner.

For real runner ownership, the legacy probe state is process-local:
`POST /api/admin/probe/run` spawns the existing probe.sh with enum arguments,
`GET /api/admin/probe/status` reads that process state and logs are SSE.
The separate quick-check/benchmark owner also depends on existing VPS and
health API credentials and selected target admission; it uses SSH and
background task flags. Do not mount synthetic idle/status substitutes.
Migrate only after a common exclusive runner lease, durable process
identity/reconciliation and bounded log protocol are qualified with local
fixtures; external operator actions remain with the current owner until a
quiescent handoff. No new DB grants or remote execution permissions.

## Probe runner ownership: isolated durable lease boundary

The native probe request parser retains only the legacy node/engine enums
and exact two argv tokens. Pure owner state models explicit initial idle
(from a proven handoff only), prepared reservation, running receipt bound
to PID + process start ticks + boot ID, and completed receipt. Durable
records are strict versioned canonical encodings, never implicit idle on
missing/corrupt state or stale PID. Only an observed matching child wait
receipt may complete; an absent process alone requires reconciliation.

Native fixture transactions use the same pinned 0700 directory, single-link
0600 file validation, independent directory flock, atomic bounded CAS,
fsync/rename/readback and no-unknown-pending overwrite as the VPS secure
fixture. The shared private small-state helper retains the VPS transaction
semantics and catalog lock convention. The probe fixture can only create a
fresh disposable directory; it cannot receive a production path or launch
any command. Real local child, concurrent reservations, stale receipts,
missing/corrupt/unknown pending and symlink/hardlink are covered. The
500-line bounded log ring uses monotonic sequence rather than the legacy
SSE array index (which loses new lines once full), with a 4096-byte UTF-8
line cap and explicit dropped count.

This is not a production runner owner or mounted status/POST/SSE. Remaining
work: pinned canonical handoff, actual child runner transport, durable log
witness and restart reconciliation, authorized HTTP endpoints and fixture
end-to-end. No external probes, process kills, SSH, DB rights or prod
configuration changed.

## Real local probe transport and candidate HTTP coordinator

The native fixture transport now reserves the durable lease before actual
local child spawn, derives exact node/engine argv, captures PID/start/boot
receipt, drains stdout/stderr concurrently with bounded lines and 500-line
cursor, and records completion only after the actual owned child wait.
Spawn failure leaves prepared state and denies retries.

The explicit candidate fixture router mounts the exact Node probe run,
status and logs paths over that real local child. Admin session admission
and browser-origin checks precede mutation; duplicate running requests
return 409 with PID, missing/uncertain prior receipt returns 503 instead of
fabricating idle, and SSE flushes final logs before done with sequence
overflow accounting. The actual loopback HTTP test verifies running POST,
streamed stdout/done and subsequent idle. Only fixed synthetic local
programs are admitted; no production startup flag or main.rs registration
exists. These three routes remain excluded from ordinary installed route
coverage until the canonical probe.sh worker package, durable ownership
handoff, restart log witness and real operator role are qualified together.

## SmartDNS client mutation fixture admission

The native fixture write port models legacy generate/rotate and enabled
toggle on smart_dns_clients. Exactly 24-byte entropy becomes lowercase
48-character hex; the actual one-statement SQL fences the user+VPN-client
target (including disabled existing users), preserves created_at and the
toggle ID, re-enables on rotate, returns distinct missing user/client and
fails a duplicate ID atomically. No existing client credential is selected
by the writer and no account/password/token/profile permissions are used.

Only the named disposable Unix-socket ranking fixture role, with the
explicit fixture marker and narrow column admission, can construct this
writer. The test captures real Node repository semantics on a separate
disposable cluster, then compares native outcomes to that capture. The
ordinary admin account writer is not reused or broadened. Neither
generate nor toggle is mounted in native startup: live existing SmartDNS
writer rights, entropy owner and quiescent handoff remain required.

## Incremental telemetry event recognition

The native event parser now shares the existing history-read UTC datetime,
JS number and vocabulary validation. It preserves top-level field stripping,
target passthrough, UTF-16 string bounds, safe positive sequence, exact
wire/network and optional execution locality coherence. The retained capture
runs the real Node parseVpnTestEvent; 34 synthetic cases match Rust
recognition and output. Pure terminal status precedence is retained as well.

No ingress HTTP route or DB writer is mounted. The old Node event insert
uses ON CONFLICT DO NOTHING but still upserts a run on a conflicting retry;
payload can override the validated target object. A future native writer
must prove atomic event+run commit and exact duplicate receipt, reject
mismatched replay/ambiguous target and bind the existing bearer scope.
The existing independent read-only telemetry role is not expanded.

### Telemetry ingestion transaction fixture (not mounted)

The existing public Node POST `/api/telemetry/vpn-tests/events` still owns
health-bearer and fixed-bootstrap admission. The native pure writer projection
reuses its parser but rejects a conflicting `payload.target`, a sequence outside
PostgreSQL INTEGER, and an explicit artifact URL other than the exact managed
run artifact route. It derives missing final summary through the existing
endpoint aggregate. The disposable SQL consumer serializes run updates and
commits event plus index in one transaction; exact retries do not update a run,
while event-ID/sequence collisions reject rather than silently altering it.
This is intentionally stricter than the legacy two-query behavior.

The fixture uses the exact two table schemas, bounded transaction timeouts and
a dedicated minimal Unix-socket-only role. The synthetic DDL contains a
run-index rejection constraint to prove rollback of the event. No production
role, bearer admission, runtime mount, external network or ingestion ownership
has been activated. Run `tests/fixtures/telemetry-ingest/run-isolated.sh` with
the exact freshly compiled ignored-test binary.

### Native routing check and Xray redirect delta

The exact Node routing check oracle covers 16 synthetic route inputs and four
query validation shapes. Native `GET /api/admin/smart-dns/check` is mounted
only with the current explicit Smart DNS delivery manifest, reuses its
canonical policy reader and approved normalization/default inputs, and
returns legacy normalized policy **including revision** and the exact
multi-scope result DTO. No alternate policy store, DNS call or write is added.
Legacy Xray aliases `GET /admin/xray-policy` (302 to
`/admin/smart-dns#smart-dns-check`) and `POST /api/admin/xray-policy` (303 to
`/admin/smart-dns`) use existing admin admission; POST also requires the
existing browser-origin check. They are redirects, not a policy writer.
The destination Smart DNS HTML page itself is still unmounted.

Compared with the latest prior 16/93 exact-method inventory, these three
conditional native startup mounts bring the count to 19/93, leaving 74
methods absent. This count is route presence and qualified scoped behavior;
it does not certify the redirected destination or production cutover.

### Native Smart DNS page delta

`GET /admin/smart-dns` is mounted only by explicit native v2 admin-display
source refresh, controlled legacy catalog ownership fence, existing delivery
policy manifest, and page Geo/status manifest. The same complete locked
generation supplies current draft, effective capability/display targets,
canonical restricted catalog view and control CIDRs. No second draft path or
raw secret-backed display record is used. Node page queries, checks and
escaped notices, missing/malformed observations, auth, current native draft
after POST, and stale display denial are qualified by the complete HTML
oracle and actual installed HTTP acceptance.
This adds one conditional method to the prior 19/93 inventory: 20/93, 73
remaining. The page's other Node write/operator actions are not claimed as
native, and production startup is not switched.
