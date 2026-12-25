# Native GeoAuto status reader

Explicit Linux native startup flag `--geo-auto-status` requires the existing
admin read database. It mounts GET /api/admin/geo-auto/status. Fresh admin
admission runs before the source is contacted; unauthorized API/HTML requests
retain the legacy denial behavior. The JSON is the same redacted four-group
display DTO as Node, and the response is no-store.

This is one read-only provider for both status and the future dashboard. The
source is exactly the existing GeoAuto owner at HTTP 127.0.0.1:21181/status.
No request-supplied URL, proxy, redirect following, live probe, alternative
authority or config write. Total deadline 1500 ms (including worker dispatch),
header/body/framing limits; oversized, malformed or unavailable sources produce
the legacy unavailable display. Moscow date formatting loads a bounded,
root-owned TZif Europe/Moscow file once at optional startup and uses its historic
offsets and fixed future rule, not process-global TZ or guessed offset.

The stage fixture binds the exact fixed loopback port only when free, solely
inside a temporary owned test listener on the disposable dev host, with isolated
Unix PostgreSQL admin sessions. It checks prior native startup RED, actual GET
success/future/stale/error/timeout/redaction, auth before input access, and no
redirect. The independent TCP fixture covers content-length, chunked, EOF,
malformed/oversized wire and deadline. Actual Node synthetic time/date oracle
checks modern and historical transitions, BCE/extreme dates, and invalid input.

The flag remains opt-in; production startup/GeoAuto owner are unchanged.
Rollback: disable the flag (or review/revert candidate), no owner state changes.
