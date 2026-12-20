# Mac canary watchdog

This supervisor is a separate native process. It does not depend on the Bez CLI,
its Python runtime, the web UI, SSH, or the VPN connection to observe lease expiry.
Only the external controller sends heartbeats over a working management session.
The local test worker must never renew its own lease.

## Verified durable recovery capability

Fresh enrollment requires the installed fixed root helper to return a valid
`bez.proxy-control.v1` reply for `proxy-capabilities`: the bound UID must match,
durable restoration must be available, the writer must be stopped, and the
current state must be verified off with zero owned groups, no blocker and zero
uncertain generations. This check happens before lease or launchd registration.
The watchdog does not install a helper or change authorization policy.

The native component must be the regular, root-owned executable
`/Library/Application Support/BezVPN/bez-network-control`, with safe root-owned
ancestors and no extra hard links. The watchdog invokes only the canonical fixed
helper through passwordless, noninteractive sudo. It sends no UID or filesystem
path to privileged proxy actions.

New leases immutably require durable proxy recovery. If the component disappears
or its readback fails, they cannot report safe off. An older expired lease can
still verify a read-only no-op when the component is absent and no owned network
changes remain. Any installed entry, including an unsafe file or dangling symlink,
excludes that legacy fallback.

Status and heartbeat return the last verified capability as a fast projection,
with `cached`, `observedAt` and `ageSeconds`. They do not invoke privileged
commands. Status reads the atomic lease and receipt without the cleanup lock;
heartbeat rejects an already expired or stopped lease before taking the lock,
while an active renewal remains serialized. `globalRecoveryAvailable` is the
last observed capability, not an additional authorization gate. Enrollment, cleanup
readback, recovery and disarm always obtain a fresh bounded capability reply.
A failed cleanup readback overrides the enrollment projection.

## Build without changing the running client

Compile in a private build directory on the target Mac:

```sh
swiftc -Onone -D BEZ_CANARY_FIXTURES -target x86_64-apple-macos12.0 BezCanaryWatchdog.swift -o watchdog-fixtures
./watchdog-fixtures --self-test
swiftc -O -target x86_64-apple-macos12.0 BezCanaryWatchdog.swift -o watchdog
```

Fixture execution uses private temporary files, model checks, and two isolated
fixture child processes. It verifies deadlines and termination of those children,
including a child that ignores SIGTERM and one that continuously writes output.
It never arms launchd, stops client processes, or changes network settings.
Keep -Onone for fixtures because their assertions must remain enabled.

## Controller interface

`D` is a fresh private directory under
`~/Library/Application Support/BezCanary`; the candidate must be an exact regular
file owned by the logged-in user. The protocol describes Local, Global, and off
transitions. Enrollment starts from verified clean Local/off proxy state; a
pre-existing Global, unmanaged loopback proxy or uncertain prior writer blocks it.
The other enrollment checks reject active root DNS/VPN and stale DNS ownership
artifacts.

```sh
watchdog arm --dir "$D" --ttl 90 --max-seconds 900 --candidate "$CANDIDATE"
watchdog heartbeat --dir "$D" --token-file "$D/lease.key"
watchdog status --dir "$D"
```

The mutable heartbeat deadline is bounded by the immutable absolute deadline.
Clock rollback, reboot, missing or corrupt mutable state, and contact loss expire
the lease. A heartbeat cannot revive an expired lease. Native state recovery uses
the original enrollment and never creates a fresh 15-minute budget.

The status schema is `bez.canary.watchdog.v1`. The worker must require `phase` to
be `armed`, `watchdogAlive` to be true, `manualStop` to be false, and at least
15 seconds in `remainingSeconds` before starting each mutation. Its candidate
process group should be terminated when those conditions fail.

For a forced expiry fixture, use:

```sh
watchdog expire --dir "$D" --token-file "$D/lease.key"
```

For the actual lost-contact test, stop sending heartbeats and observe natural
expiry. The final receipt must have `forced: false` for that test.

## Expiry and ownership

The watchdog creates the persistent STOP latch only if the name is absent.
A pre-existing STOP, including an unrecognized one, remains untouched.
The watchdog disables and unloads the exact owned user jobs, stops exact owned executables and registered
installer candidates after rechecking PID identity, and disables Bez auto-update.
A matching expired lease and STOP latch fence the fixed `proxy-off` request.
The root component restores only its own journal. Its successful receipt must
verify off with zero owned groups and a stopped writer; the watchdog then obtains
an independent `proxy-capabilities` readback. The root journal is checked even
when the user-level ownership snapshot is empty.

A foreign loopback proxy is an activation blocker for fresh Global enrollment,
but does not invalidate verified Bez off state. A successful owned-off proof and
settled readback still allow manual recovery/disarm while that foreign proxy is
preserved. Late-writer uncertainty continues to block stopping the watchdog.

A separate read-only plan compares legacy user proxy groups with recorded
Bez-applied values, including the PAC URL and enable flag together. It preserves
foreign changes. A remaining legacy restoration cannot be authorized by passing
that user snapshot to root and is reported as `legacy_proxy_restore_unverified`.
No owned change is silently skipped as successful.

Network inspection runs in an exact private watchdog child with an eight-second
deadline. The parent terminates a timed-out child, continues the remaining stop
steps, and records the error. It writes a cleanupPhase receipt before each
potentially slow stage, so a stalled operation leaves progress evidence.
The child validates the enrolled private binary and lease. Restoration additionally
requires the matching expired lease and persistent STOP latch; it never takes the
parent's control lock. There are currently no native network write calls in this
watchdog. Fixed root proxy actions run in separate bounded processes: the
component advertises a worker budget of at most eight seconds, and the watchdog
allows twelve seconds including process startup and termination. A helper timeout
does not prevent the later DNS/VPN cleanup stages or their receipts. DNS/VPN
commands share one 60-second monotonic stage budget, with time reserved for VPN
if both are needed. This is not a bound for the complete cleanup or proof that
a timed-out privileged mutation stopped.

Existing fixed privileged dns-off and vpn-off actions are used only for new
root artifacts observed after clean enrollment. Manual hosts are never edited by
the watchdog, and it never invokes `hosts-off`.

The receipt distinguishes a helper request from verified off state. Truncated or
failed process/listener inventories, mismatched stop latches, an enabled owned
launchd job, a network worker timeout, or unknown root status prevent safeOff: true.
The launchd reader accepts exact true/disabled and false/enabled states.
An absent label in a complete valid map means enabled. Empty or invalid-UTF-8
foreign label names do not affect the exact ASCII labels being verified. Malformed
rows, unknown states, duplicate requested labels, or truncated output fail closed.
Listener readback
uses the saved original and current `socks`/`http` ports plus web port 28110.

After three clean passes, the watchdog remains alive and observes state without
reapplying network preferences. A late owned process, service, proxy change, or
verification failure triggers cleanup again. Cleanup and manual recovery share
the same control lock, so an old cleanup pass cannot undo completed recovery.
The updated CLI checks the stop marker before mutations and again at activation
boundaries. A setup rollback restores files and keeps backups while leaving
services off when the watchdog has stopped the test.

## Finish or recover explicitly

After verified safe off, stop only this watchdog and leave Bez stopped:

```sh
watchdog disarm --dir "$D" --token-file "$D/lease.key"
```

The stop latch remains. To allow later manual use, run the explicit recovery
command locally with the matching token, either before or after disarming:

```sh
watchdog recover --dir "$D" --token-file "$D/lease.key" --ack-manual
```

Recovery and disarm require a fresh off-state inventory and a verified root
readback with zero uncertain generations. Retained late-IPC intents can coexist
with a currently verified off state only while the expired watchdog keeps
monitoring. They prevent stopping that protection or clearing its latch; the
watchdog never deletes the root journal or bypasses this uncertainty.

Recovery restores the previous enable
state of only the labels disabled by this lease and the previous auto-update
preference when it still matches the watchdog's write. It clears only the
matching stop latch. It does not load services, reconnect, or activate a saved
baseline. If recovery precedes disarm, run disarm afterwards to remove this
watchdog's launchd registration. A subsequent reviewed test uses a new directory
and new lease. Arming cannot clear an existing STOP; use authenticated recovery
for the exact owning lease. An unrecognized STOP stays in place.

Keep the private enrollment, network snapshots, and lease token on the Mac.
Public receipts contain state, counts, labels, and local listener endpoints;
they omit proxy/PAC credentials and URLs.

### File-only installer recovery

From a retained, trusted generated installer script, run the manual
`setup-recover NONCE PREIMAGE_SHA256` using the nonce and manifest digest recorded before
the first installer mutation. A guarded controller may capture
`bez.setup-preimage.v1 NONCE SHA256` from stderr when it runs setup with
`BEZ_SETUP_RECOVERY_ANNOUNCE=1`; it must not discover and choose an arbitrary
stale setup directory after contact is lost.

Recovery takes the same desktop installation lock, validates the protected
preimage and only replaces exact installer-acknowledged files. The current
launcher, materialized/base configs, and web/tray plist writes are covered.
It will not replay an unacknowledged write, take over a changed file, start
a service, alter DNS/routes, or remove STOP. Check the structured counts;
an unacknowledged file is not a successful full rollback. The read-only
preimage evidence is retained for retries; it is not permission for automatic
watchdog recovery. The independent watcher does not call this command yet.

One guarded install per lease can opt into binding the setup record before
the first launcher replacement. Include the same absolute installer path in
both `--setup-candidate` and `--candidate` at arming; the
watchdog captures its hash. Run setup with `BEZ_SETUP_REQUIRE_WATCHDOG=1`,
`BEZ_SETUP_WATCHDOG_DIR` and `BEZ_SETUP_WATCHDOG_SHA256`. Under the
same lease, the candidate authenticates using the private token file and
must receive the exact nonce/digest acknowledgement from the reviewed
watchdog binary before it can replace the launcher. Expired, STOP-latched,
unverified, or already bound leases refuse the write. The binding captures
the installer preimage and hashes of the existing network/proxy snapshots;
it does not authorize service reactivation or trigger replay on its own.

On natural lease expiry, guarded setup retains the preimage until the
independent watchdog has evaluated it. Once the owned process/listener/service
inventory is quiet and the exact expiry STOP is still present, the watchdog
may invoke the repository-pinned file-only replay via system Python. Explicit,
foreign, malformed and forced STOP states cannot authorize that invocation.
Replay checks the same STOP again before each restore, verifies baseline
and staged identities, takes the desktop lock without waiting, and budgets
at most ten seconds within the 100-second window measured from observed
lease expiry. Its receipt is separate from network and service status.
It does not restart the previous services, assign routes, or clear STOP.

### Explicit native package approval

The package does not enable guarded networking, arm launchd or start a
service. The root installer only adds the fixed guarded FD and DNS
commands when these pre-existing root-owned, singly linked, mode-0600
records agree with each other and the exact installation:

- Package approval pins the installing UID and the hash of the packaged
  watchdog. That hash is also verified against the package sidecar.
- The native enrollment record enables root receipt enrollment, not an
  activation by itself.
- The native approved route record pins that UID and the fingerprint of
  the normalized owned routes; the root broker verifies it again against
  the observed live generation before any guarded DNS apply.
- The effects record binds the same UID and watchdog hash to the SHA-256
  of the exact newly staged root native-Xray policy and approved normalized
  route fingerprint. It cannot be reused after a policy or watchdog change.

Without the effects record no additional permission is granted; an invalid
record rejects installation before changing the fixed helper or sudo policy.
Approval does not grant arbitrary commands, change STOP, restore previously
running services, or make the ordinary desktop UI opt in automatically.
The current guarded DNS action is global and not yet suitable for proving
isolated DNS mutation with an otherwise untouched runner network.
