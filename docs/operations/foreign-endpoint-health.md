# Home and foreign endpoint observations

The Rust admin overview shows `работает`, `не открывается из дома`,
`сломан`, or `нет данных`. A working home observation suffices. A failed
home observation requires a paired foreign observation: foreign success
means unavailable from home; two failures mean the configured client
profile failed at both locations, not proof of a server-side root cause.
Missing or stale observations are not failures. Subscription publication,
the home check window and client profile assignment are unchanged.

Enable the foreign check on the **exploration** job only, using an operator
drop-in (not in the public configuration). Set `VPN_PANEL_FOREIGN_HEALTH_GROUPS`
to a private JSON file mapping existing SSH aliases to arrays of assigned
direct endpoint IDs. An alias must be a non-relay foreign host, independent
of both the home network and the target endpoint. Use one vantage per
endpoint, no changes to accounts, keys or permissions. Its SSH host key
must already be pinned and native Xray, Python and curl must already be
installed. The job uses the same diagnostic subscription and test plan as
the home check; only the selected outbound configurations go to the
foreign host, over SSH stdin. The native clients use temporary files and
loopback SOCKS, and have no relay outbound or fallback.

`VPN_PANEL_FOREIGN_HEALTH_CACHE` can point at an absolute path, set on
both the exploration job and Rust panel. Otherwise both use
`data/foreign-endpoint-health.json` under their working directory.
That directory must already exist and be readable by the panel and writable
by its scheduler (normally the same runtime account). The cache contains
only endpoint IDs, timestamps and booleans. A cache entry is accepted only
while the latest home result is at most 30 minutes before or after it, and
both observations are no more than 75 minutes old. An unavailable foreign
host, client startup failure or missing result leaves `нет данных` for a
failed home check, rather than reporting a confirmed outage. Sunset or
rollback: remove the operator drop-in or stop supplying the cache.

## Acceptance observations, 31 December 2026

The copied home run used for validation finished at 21:33 MSK. The headline
using the latest verdict was 16/24; a majority-based headline gave 15/24.
The ninth row was direct US XHTTP H2: its rolling window was 2/5, but its
latest full client check passed. The independent foreign client also passed
that direct profile. Of the eight current home failures, four passed from
abroad (DE gRPC, both DE Hysteria2 profiles, FI Hysteria2), and four failed
at both vantage points (DE direct/Reality, WS, XHTTP, and XHTTP H2). The
latter failures are not an inference from ping or proof of a server defect.

The direct US H2 path is not the retired H2 path behind the HTTPS front.
A diagnostic HTTP GET on the direct listener negotiated TLS/HTTP2 from both
networks and returned the expected non-session 404; the real Xray client
passed separately. The retired HTTPS-front path returned its configured
410 and was not in the enabled catalog. Do not remove that retirement rule
as a fix for the direct endpoint. Earlier direct results really did flap:
at 20:14 and 20:28 MSK the HTTPS gate and expected exit passed while native
Telegram DC handshakes hit the 3-second deadline; at 21:10 all seven HTTPS
requests timed out. The server retained no Xray request or error logs for
that interval, so the exact cause of the historical 21:10 timeout cannot
be established from that run alone.

At 22:04 MSK a concurrent read-only retest reproduced the full outage
from home and localized it **before XHTTP**. Two ordinary TCP connections
from server-100 established, but both TLS handshakes timed out; the real
Xray client also timed out on HTTPS and passed 0/5 primary Telegram DC
checks in each round. At the same time a non-relay foreign VPS using the
same direct subscription profile negotiated TLS with ALPN `h2`, verified
the expected exit over HTTPS, and passed 5/5 primary DC checks in both
rounds. An origin-local client targeting the same listener over loopback
with the same SNI and profile also passed both rounds. A later standard
TLS handshake from home negotiated `h2` again without a deployment.

This is evidence of intermittent, home-path TLS failure, not of a
globally broken XHTTP listener or a wrong XHTTP path, mode or credential.
The test did not identify which network device stalled TLS and does not
prove that the earlier post-connection Telegram failures had the same
cause. Changing XHTTP client connection reuse or running the DC checks
serially did not restore the fully failing home probe. There is no
justified server configuration change for this finding. The ready client
fallback is the existing direct US WebSocket profile (`us-direct-ws`):
a paired home check verified the expected HTTPS exit and 20/20 primary
DC checks on that profile while direct XHTTP H2 passed 0/20 DC checks.
No live setting was changed.
