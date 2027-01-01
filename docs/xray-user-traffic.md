# Xray user traffic: measurement and one-server rollout

## What counts

The Rust panel polls explicitly enrolled Xray processes about once a minute
through the existing local or authenticated SSH management path. It reads
`statsquery -pattern 'user>>>'` without reset; the VPS view uses the same
command builder and parser. The API stays on `127.0.0.1` in the Xray process's
network namespace. Nothing is written to disk on the VPN nodes. No destination,
client address, online-user IP, VLESS key, or raw counter name is stored by
the collector.

Use the current Xray `email` at level **0**, not a new account-name scheme.
Map the email to the membership reconciler's `login#key_id`, the plain login
on older inbounds, or a verified per-source legacy alias. Several emails can credit one account; delta each counter
before summing. Daily rows are keyed by immutable account ID, so renaming
does not move or delete history. While old emails are still effective on
Xray, list them as aliases until the membership worker converges. Reserve
root and relay names, exclude service credentials listed in the private
inventory, and never attribute unknown or ambiguous names to a card. Their
raw counters remain separate in the existing VPS view.

**Count at the first user-facing hop.** Direct traffic counts at the exit,
relayed traffic at the relay. At an exit, exclude the exact transport email
used by each upstream relay. The read-only audit found both a dedicated
transport credential and a relay transport using an enabled panel user's
credential. The latter must be declared in `mixed_aliases` at the exit even
if the same key is also used directly. Xray merges both paths into that one
counter, so panel-side exclusion prevents double counting but makes direct
volume using that alias unavailable; the card explicitly warns that coverage
is partial. It still counts that user's other distinct, eligible aliases.
Do not attempt to subtract a relay's entire ingress counter from the exit:
not all packets entering the relay necessarily reach that exit. Exact
coverage of the mixed alias requires a separately approved transport key
split; this PR does not change any key.

## Failure and day accounting

The panel checks systemd InvocationID/MainPID (native) or container
ID/start time/host PID (Xray as container PID 1) before and after each read,
rejecting a response that straddles a restart. The first successful sample
seeds the baseline instead of crediting pre-enrollment traffic as today's.
A per-source transaction lock serializes read/commit. The last cumulative
baseline and daily increments commit together. If the SSH/RPC response or a
DB commit acknowledgement is lost, the next poll sees the cumulative value
and the committed baseline. It adds only the difference (including zero on
replay). A new process starts its own generation even if the new counter
already exceeds the previous one. The admin reset action is blocked for
configured measured exit sources; do not use manual destructive stats queries.

**An abrupt exit can destroy a not-yet-read RAM counter.** Neither polling
with deltas nor polling with reset can recover those bytes. The panel retains
all committed volume, marks the transition window as potentially incomplete
and starts collecting the new generation. A planned restart needs a final
successful read **after** draining, to preserve the full sum. If a final read
cannot be obtained, don't claim a complete interval. The same limitation
holds for an unobserved out-of-band reset. A detected decrease is marked as a
possible gap. A lost response with the same surviving Xray process does not
lose bytes or create a gap.

Day buckets use the Moscow date of the successful poll (not per-packet time).
An interval spanning midnight, including a delayed successful retry, is
credited to the day of that poll. Thirty days includes today and the preceding
29 calendar days. The admin card reports unavailable/stale sources and will
not substitute a zero for a window without a measurement during an outage.

## Staging evidence

Official Linux/amd64 Xray **26.12.22**, build `cb0b20e`. Isolated loopback
fixture: two exit processes, one relay, two credentials, and a synthetic
payload service. No production config, route, or service was used. The
fixture ran `xray run -test` per config and read back effective email and level
from `inbounduser` on all three server processes, including PR 60's managed
`login#key_id` names and a legacy alias. It tested both directions on
direct and relayed paths, dropped one read before a successful cumulative
read, replayed the final sample, and restarted the first exit after its final
drained read. The new generation during the test had more upload bytes than
the previous generation, exercising epoch-based rather than decrease-based
detection.

| User | Expected sent / received (bytes) | Counted sent / received (bytes) |
| --- | ---: | ---: |
| 1 | 18,874,368 / 37,748,736 | 18,874,440 / 37,748,736 |
| 2 | 8,388,608 / 16,777,216 | 8,388,640 / 16,777,216 |

The 8-byte application length header per transfer accounts for the upload
difference (<0.001%; acceptance ±5%). The fixture also observed nonzero
transport-credential counters at the exit; the fixture deliberately maps
that alias to a user and verifies the exit exclusion still wins. An isolated PostgreSQL 18 test exercised the actual daily upsert,
failure flag, retry/replay, generation change, and two-source detail query.

Load: one fresh exit per run, same Xray build, 48 TCP transfers (288 MiB, two
users) per run, three interleaved runs per mode, one final stats RPC in the
enabled mode. Linux `/proc` user+system CPU tick delta, end RSS and VmHWM:

| Mode | CPU seconds, individual runs | Median CPU | Median RSS / peak |
| --- | --- | ---: | ---: |
| Off | 0.38, 0.36, 0.36 | 0.36 s | 36,300 / 36,300 KiB |
| On | 0.39, 0.37, 0.39 | 0.39 s | 37,796 / 37,796 KiB |

This is about +1.5 MiB RSS and +0.03 CPU seconds over 288 MiB in this short run. It is not a WAN, TLS/REALITY, or high-concurrency
capacity claim. Check the first server's headroom before proceeding. A repeat with the managed names
measured 0.39 s / 36,624 KiB off and 0.38 s / 37,860 KiB on (median CPU / RSS);
CPU differences in these short runs are not a capacity estimate.

Reproduce from `rust/bez-panel-server` with an official fixture binary and
a disposable, non-production PostgreSQL URL:

```sh
XRAY_261222=/path/to/lab/xray cargo test --locked --features subscription-pg-sqlx \
    --test user_traffic_lab -- --ignored --nocapture
cargo test --locked --features subscription-pg-sqlx --lib traffic
BEZ_TRAFFIC_TEST_DATABASE_URL='postgresql://fixture@localhost/fixture' \
    cargo test --locked --features subscription-pg-sqlx --bin bez-panel-server \
    traffic_postgres_loss_replay_and_restart -- --ignored
```

## Read-only audit and coordinator rollout

No production configuration, process, or subscription was changed. Two
existing exits already serve StatsService on loopback with level-0 counters;
live RPCs returned user counters. The remaining audited exit, the native
relay, and both Xray processes on the containerized relay host had no stats
or StatsService. The inspected provisioned users already had emails matching
their panel logins at level 0 at the time of the audit. After membership
reconciliation, verify expected `login#key_id` identities as well. Runtime relay outbound credentials were
compared with the exit inbound credentials and the panel client inventory.
Keep the actual per-process inventory, transport aliases, and account IDs
in protected operations config, not the public PR.

1. Deploy the panel schema. PR 60 owns membership; collection shares its email
   formatter and does not change membership reconciliation or HandlerService updates. Do not have a sync/deploy writer
   overwrite a candidate config during rollout. Confirm that the current
   release's writer preserves email, level and the stats/API configuration;
   persist counter-only changes in the private deployment source of truth
   before activating them.
2. One process at a time: document the first hop and verify its transport
   identities across every receiving exit before enrollment. Where counters
   already work, **do not** edit the config or restart Xray: verify existing
   loopback binding, level-0 policy, and a non-destructive `statsquery`.
   For mixed aliases populate the exact exclusions before enrollment, even
   if that relay is not yet enrolled. Do not claim coverage of non-enrolled
   relays.
3. **Only for Xray without counters:** save a timestamped permissions-protected
   copy of the active config and service/container settings. Modify only a
   staged copy: add top-level `stats: {}`, enable `statsUserUplink` and
   `statsUserDownlink` under `policy.levels["0"]` without removing other
   policy fields, and append `StatsService` to the existing API services.
   If no API exists, add a dedicated `dokodemo-door` inbound bound to
   `127.0.0.1`, a matching API tag and a priority routing rule from the
   inbound tag to that API outbound. Preserve inbounds, client names,
   keys, rules and transport settings. Do not publish the API port from a
   container. Inspect the diff privately and run
   `xray run -test -config "$candidate"` with the installed Xray version
   (inside the matching container context if needed). A binary upgrade is
   a separate change.
4. Schedule a short interruption. If previously metered, drain and confirm
   the final sample committed before the restart. Atomically install the
   validated config and restart only the selected process. Check service
   health and the actual loopback API bind, read back effective client
   email/level, and confirm controlled direct and relayed transfers using
   known test accounts without a counter reset. Only then enable collection
   for that process in the panel's protected config and reload the panel.
   For example (fictional placeholders):
   ```json
   {
     "xray_traffic_sources": {
       "meter-example": {
         "vps": "inventory-entry-example",
         "unit": "xray-example.service",
         "xray": "/example/bin/xray",
         "port": 10085,
         "exclude_emails": ["example-transport"],
         "mixed_aliases": {"example-shared-email": 123},
         "aliases": {"example-old-login": 456}
       }
     }
   }
   ```
   Use a unique stable source alias and omit `vps` only for local execution.
   Set `VPN_PANEL_XRAY_TRAFFIC_KNOWN_HOSTS` to the absolute pinned known-hosts
   file used by the panel. For Docker use `container` **instead of** `unit`,
   ensure Xray is PID 1, and verify the already-authorized management account
   can perform non-interactive `docker inspect` and `docker exec` over its
   existing path. Do not add general Docker or sudo privileges for collection.
   Verify `last_success` advances and check card deltas after the baseline and
   a controlled transfer. Observe a full normal cycle before proceeding.
5. On failure, stop the rollout. Remove the enrollment (or roll back the
   panel config) without deleting daily history. If the Xray config was
   changed, drain and capture the final sample when possible, restore the
   saved config and service/container settings, validate the restored config,
   restart only that process and verify the original client paths. A
   panel-only enrollment rollback does not require restarting Xray.
