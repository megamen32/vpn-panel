# Native admin test center: explicit source and owner boundary

This optional Linux native mount is not the default Node replacement. It serves
the exact active test-center page and legacy /admin/endpoints redirect. It
does not claim that probe, benchmark, ingestion, or other action owners are
already migrated.

## Read-only startup

After existing --admin-users-pg-env and --vpn-tests-read-pg-env options, select
--admin-tests-page-manifest FILE. The file is an explicitly approved private
owner manifest:

```json
{"schemaVersion":1,"timezone":"UTC","testPlanFile":"test-plan.json","accountSettingsFile":"account-settings.json"}
```

Source paths may be canonical absolute paths or local basenames, never
symlink or dot/dotdot aliases. The test plan is the same canonical source
read by legacy Node and the runners; do not create a second writable copy.
The account settings source must be the same startup manifest if the account
runtime is also mounted. Its existing builtInOrder supplies the
user-facing-endpoint classification, frozen at startup like Node. UTC must
match the legacy server's display timezone before actual migration. Test plan
is observed once per request; invalid/missing source fails closed. Render only
display fields, never sshHost, credentials, or raw configuration.

Admin session and endpoint-health reads use the existing admin role;
the page queries just id,label,kind,enabled,sort_order from endpoints.
Endpoint score rows use the already separate telemetry reader and existing
three-day score query/domain function. No grant changes. If an actual
deployment role lacks this existing read scope, stop rather than broadening
it implicitly.

## Target toggle writer (controlled handoff, optional)

Only after confirming every legacy writer of the canonical test-plan.json
uses the shared .owner-lock and native-owner marker (upgrade/stop old
unfenced writers), qualify the same canonical owner directory as private
0700 and plan file as regular, owner-only 0600, one link. Do not chmod, move,
copy or activate a real plan without an explicit production owner transition.
No hidden parallel plan authority is allowed.

Under a controlled isolated test, inspect exact raw bytes and SHA256;
--fence-test-plan ABS_PLAN EXPECTED_SHA reserves native authority only if
the exact source still matches and the shared legacy writer lock is free.
The optional --admin-tests-targets-write is accepted only with the page
manifest and exact marker/source validation. Every authenticated, same-origin
PATCH validates bounded JSON and target ID before accessing the file, checks
the persistent marker and takes the shared owner lock, preserves all other
JSON fields, and commits via exact raw compare-and-swap and atomic replacement.
Unknown/malformed/stale/busy requests never write. Two concurrent distinct
updates serialize or a known 409 may be retried; no lost update. An ambiguous
pending file stays closed for explicit reconciliation.

For a controlled rollback, verify the expected current raw SHA, same marker,
owner and quiescent lock; --rollback-test-plan ABS_PLAN EXPECTED_SHA removes
only the exact marker, not the current plan. A native writer then fails closed;
the updated legacy writer can resume against the same source. Never replay a
failed/uncertain fence or rollback without readback. This is not a production
activation instruction.

## Acceptance

The actual installed native package is qualified on disposable Unix-socket
PostgreSQL and synthetic owner files. The Node oracle invokes the real
listEndpoints, getEndpointHealth, getVpnTestEndpointScores and testsPage
against that same synthetic DB; whole HTML byte equality, denial-before-source,
legacy alias, raw NUMERIC display, target pause/resume, concurrent CAS, stale
fence/rollback and missing/malformed source are checked. Do not run
vpn-testing/probe.sh for qualification: it currently uses a privileged
subscription-token lookup and broad process/remote-container cleanup.
