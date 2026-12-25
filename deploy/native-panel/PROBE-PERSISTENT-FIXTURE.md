# Persistent synthetic probe owner qualification (not production)

This is a fixed local no-network fixture. It never invokes the legacy
vpn-testing/probe.sh, SSH, Docker, real subscriptions, or path-supplied commands.
Do not enable it as a production probe service. It does not replace the real
legacy probe backend and does not count as a migrated production-capable route.

The explicit fixture root must be a freshly created owner-private 0700
directory under /tmp or /var/tmp with basename bezvpn-probe-owner-fixture-*.
The fixture Node lifetime lock and native marker use the same path; native
initialization requires an empty root and no running synthetic legacy child.
The marker is installed before a persistent lease; an interrupted initialization
does not manufacture idle state. The independent OS lifetime process lock is
held by the native HTTP owner, while each lease transition uses a pinned
directory transaction lock and exact raw-state CAS. The marker, lease and lock
file are not deleted on native process exit.

Only the fixed synthetic child and finite validated ProbeRequest selectors are
admitted; child PID/start identity and owned wait receipt are required to
persist completion. An inherited Prepared or Running state after restart is
unreconciled, not idle and not a permission to replay. Known Completed state
can start a new incremented lease. SSE retains existing bounded-ring and
terminal-receipt semantics. A second native process must not mount the same
owner directory. Rollback removes the exact marker only after native owner
exit, shared lock acquisition and known terminal durable lease. It preserves
the lease receipt. Missing, stale, pending or invalid state requires explicit
reconciliation, never broad process cleanup.

Local qualification CLI:
  --initialize-probe-fixture-owner ABS_PRIVATE_FIXTURE_DIRECTORY
  --rollback-probe-fixture-owner ABS_PRIVATE_FIXTURE_DIRECTORY
  --probe-fixture-owner ABS_PRIVATE_FIXTURE_DIRECTORY (after admin PG selection)

Only disposable Unix PostgreSQL and synthetic account/session IDs are used
for installed HTTP acceptance. The legacy fixture child is fixed /bin/sh and
sleep; the native fixture child is fixed compiled Hold scenario. Tests verify
exclusive owner, marker refusal, real child/status/SSE, concurrent POST denial,
restart Prepared/Running fail-closed, completed restart/increment, and rollback.
The test never reads real subscription tokens, executes probe.sh or SSH, or
changes production service state.

Real production replacement remains blocked by the unsafe legacy script:
implicit sudo-postgres subscription token lookup; shared fixed config
directory and SOCKS port; unverified SSH host key settings; broad pkill and
container removal by name. A separately qualified real backend needs an
explicit scoped diagnostic bundle, owned runtime directories, loopback-only
leased port, verified host identity, exact process/container ownership
receipts and narrowly scoped cleanup. The synthetic lifecycle alone does not
grant that authority.
