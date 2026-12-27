# Guarded client startup

A trial is not a permanent network change. Give an entry up to 60 seconds
from its recorded start. Accept only fresh end-to-end DNS and HTTPS
observations tied to that actual entry and generation. A generic control-plane
response or a successful process launch is not a connectivity check.

The candidate identity consists of separate fields:

- routing policy: Smart or Full;
- connection mechanism: VPN, proxy or Smart DNS;
- native tunnel/transport ID (for example Xray TUN);
- exit-server ID from the local route catalog.

Each attempt records the OS-reported underlying network type and a stable
device-local keyed fingerprint, not SSID, BSSID, IP or gateway in clear text.
Collect the identity from the physical network, not the VPN adapter or exit.
The same route is immediately eligible on a different network, but not when
the user returns to a network where it already ran. A network change or loss of
the fingerprint shuts down the old trial before any new activation. Unverified
network identity cannot start a trial. Hotspots appear as Wi-Fi unless a
trustworthy upstream-type signal is available.

The operator supplies the candidate order. Journal one episode in a private
directory. Append and sync the start record before trying an entry. Never
retry an identical (underlying network, route) pair within that episode, including
after process restart.
Recovery from a pending trial, loss of confirmation, or expiry requires the
existing native shutdown path. Do not select another candidate until native
readback confirms that the VPN, proxy and DNS modifications owned by Bez have
been removed or restored. If no candidate remains, leave Bez off. Keep the
original append-only file; going online does not enable upload or truncation.

The reducer and Unix persistence in this change are not yet wired to live
activation. That integration must arm the local independent shutdown guard
before invoking the existing platform controls, distinguish normal confirmation
from a stale probe, and fail closed on journal error. The 100-second emergency
guard remains independent of the trial's 60-second policy, UI and SSH.

Native macOS shutdown/readback and the runtime interpreter are available to
integration code. Use `bez off --verify` to require both the normal Off path
and verified absence of owned proxy changes, VPN and DNS jobs. To recover a
known private episode, `bez guarded-start recover <episode-id>` replays the
journal through that same native shutdown path and records Off only after
successful readback. Recovery never activates a route. The regular startup
does not yet create/arm episodes; the launchd supervisor, collector, catalog
mapping and route-specific probe still have to be connected before enabling it.

On macOS, `bez smart-dns-health verify` is the Smart DNS path check. It
requires the OS resolver, the synthetic prefix owned by that mode, a fresh
answer from the local resolver, ordinary HTTPS to at least one of YouTube or
Telegram Web without an explicit proxy, and the same route at readback.
Both run independently. The managed peer 203.0.113.1 also needs its own
/32 on the same utun as 198.18.0.0/15 and a matching host route. The full VPN
must be off; cached synthetic host routes cannot override the prefix proof.
The existing `bez check` remains an explicit local-proxy diagnostic and must
not confirm a Smart DNS episode. This command proves the path of those
requests, not the identity of a remote exit selected by a rule; the future
trial launcher must bind the catalog's actual exit and trial generation as
well.
