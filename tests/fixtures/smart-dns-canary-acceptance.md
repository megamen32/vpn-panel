# Smart DNS acceptance outside fixtures

The public Windows build runs deterministic receipt fixtures. It does **not**
reconfigure the build runner or establish that a candidate works on real
Windows. NRPT coverage is separate; NRPT passing is not Smart DNS passing.
Keep real receipts in a private canary log: they contain interface identifiers
and DNS/next-hop addresses. Use fresh probe hostnames in each phase (or flush caches only
on the isolated test systems). Redact before sharing. Neither collector nor
verifier changes DNS, routes, router membership, or app settings.

## Windows x64 and ARM64, isolated interactive canary

Run from the candidate's checkout on a disposable VM with local console,
a known-good network snapshot and privileged rollback available. Do not use
a production/remote-only machine. Keep DHCP on at least one family and use
an ordered pair of static servers on another where possible. Retain the
installer SHA, build revision, Windows version, architecture, process/task
outcome and the time of each observation.

1. From Windows PowerShell, collect
   `.\tests\fixtures\windows-smart-dns-snapshot.ps1 -Phase before -OutputPath before.json`.
2. Run the installed candidate's documented Smart DNS command
   (`bez connection smart-dns`), and record exit code/stdout/stderr. Observe
   elevation and startup in the native client, not only a script mock. Collect
   `-Phase active -OutputPath active.json -SelectedUrl <selected-HTTPS-url> -DirectUrl <direct-control-HTTPS-url>`
   using the same snapshot script. Use endpoints whose valid TLS responses
   are 2xx/3xx; a signed 4xx/5xx is not application success. Probe A, AAAA,
   and HTTPS records separately according to policy; absence of AAAA for a
   proxied IPv4-only site can be expected and is not full IPv6 verification.
   Check the selected HTTP(S) destination and control egress with an
   independently observed SOCKS request/fixture marker and a fresh browser
   with default local-network protections. Same HTTP code alone does not
   prove either traffic path; the receipt's direct probe just bypasses curl
   environment proxies and is a reachability check.
3. Disable from the installed candidate (`bez connection off`), even if step 2 fails.
   Capture `-Phase after -OutputPath after.json` and verify:
   `node tests/fixtures/verify-windows-smart-dns-receipt.mjs before.json active.json after.json`.
   DHCP vs static and static server order must restore for each physical
   adapter family; ensure temporary TUN, routes and DNS listeners disappear.
   Any missing/failed snapshot is a failed run, not a skipped pass.
4. Repeat on a fresh canary with a deliberately stopped resolver after
   activation and without relying on the originating CLI or SSH session to
   perform recovery. Record watchdog restoration deadline, observed network,
   pending errors, and verify ordinary HTTPS from the canary console.
   Independently verify the previous candidate/runtime if testing release
   rollback; restoring DNS alone does not suffice.

## HAOS and server 44, router client on an isolated LAN replica

Use two separate sandbox edge instances, distinct upstreams, and an isolated
OpenWrt/router replica with both configured as upstreams. From a separate
LAN client (router is its sole configured DNS), prove both-on → HAOS only →
both-on → 44 only → both-on. Do not touch home DHCP, router or live resolvers
for this gate. Stop/block only one test resolver and its selected HTTPS data
plane at a time; retain a local recovery console. For each phase record:

- Authenticated edge revision, reload generation, consumed-runtime
  fingerprint and confirmation which edge answered the router. For normal
  Smart DNS, validate router-facing selected A answer, direct control DNS,
  browser HTTPS for the selected site with default local-network protections
  (no permission grant), expected tunnel egress and ordinary direct Google
  connectivity. Validate with fresh client queries, not just cached HTTP or
  requests sent directly to the live resolver. If DNS answers but selected
  HTTPS intermittently hits the failed edge, fail the phase: DNS redundancy
  alone does not prove data-plane redundancy.
- The router retains its two configured upstreams, both edge hosts retain
  their original DNS/default routes and independent public upstreams; no
  edge points at the router or the shared resolver pool for recursive DNS.
- Isolated DNS-only exposure: explicit chosen listener address/port; resolver
  answers from LAN without host-wide DNS or TUN changes. Do not count
  bypassed app-private DNS/DoH as enforced policy. Test per configured LAN
  method, and do not claim Full routing from DNS-only behavior.

## macOS matrix

| Check | Hosted / read-only | Isolated interactive canary |
| --- | --- | --- |
| macOS Intel + Apple Silicon | Rust build/unit tests, installers, shell/plist validation on each available runner | Install exact candidate and verify CLI and tray route/profile selection on each architecture |
| Standalone Smart DNS | generated policy, default-route exclusion, lifecycle dry-run | effective DNS, selected HTTPS and observed SOCKS egress, ordinary direct HTTPS, no default-route capture, complete DNS restore including prior DHCP/static settings |
| Watchdog rollback | pure guarded-start and restoration fixtures | run actual candidate install/network switch, deliberately fail, disconnect originating session; local rollback restores previous app/files/services and network within the agreed 100 seconds |
| Gateway | platform-independent planner and packaged adapter constraints | only where platform claims support; LAN client works while own host DNS/default routes stay unchanged |

Private CI remains disabled. No actual platform or rollout is marked passing
by these instructions or the receipt fixtures.
