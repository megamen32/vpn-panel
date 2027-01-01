# Go SmartDNS replacement baseline

Measured on an isolated Linux test host, 2026-12-31. Resolver source: public
[`main` at `849823515ddc00caa50b6bef8e18a5d47d2dbdbd`](https://github.com/megamen32/vpn-panel/tree/849823515ddc00caa50b6bef8e18a5d47d2dbdbd),
built from `git archive`, not from the working tree or installed binary. The
non-test Go sources and `go.mod` in the standalone and HAOS build trees matched
byte for byte at that SHA. This is a resolver baseline, not a live-service probe,
an HAOS image test, or a recommendation to switch the production backend.

## Reproduce

From the checkout containing `baseline.py`, with Linux `unshare`/`ip`/`taskset`,
Python 3 with dnspython (measured with 3.10.12 / 2.1.0), GNU Make, and Go
1.26.4 on `PATH` (`/usr/local/go/bin` on the test host):

```bash
(
  set -euo pipefail
  export GOTOOLCHAIN=local
  sha=849823515ddc00caa50b6bef8e18a5d47d2dbdbd
  stage=$(mktemp -d)
  trap 'rm -rf "$stage"' EXIT
  git archive "$sha" scripts/smartdns-go deploy/haos/transparent-smart-edge-addon/smartdns |
    tar -xf - -C "$stage"
  addon="$stage/deploy/haos/transparent-smart-edge-addon/smartdns"
  for src in "$addon"/*.go "$addon/go.mod"; do
    case "$src" in *_test.go) continue;; esac
    cmp "$src" "$stage/scripts/smartdns-go/${src##*/}"
  done
  go version
  CGO_ENABLED=0 make -C "$stage/scripts/smartdns-go" build
  taskset -c 6,7 unshare -Urn sh -ec 'ip link set lo up; python3 -u "$@"' sh \
    scripts/smartdns-go/baseline.py "$stage/scripts/smartdns-go/smartdns"
)
```

The harness checks that only loopback is up, then creates only synthetic
configurations and a local UDP fixture with per-name counters. No live service,
client, router, production config or private data is used. It starts and reaps
a separate process for the matrix, then one fresh process and upstream per
load run. All work is confined to the new user/network namespace except source
extraction and build; no host interfaces or DNS settings are changed. CPU
affinity was `6,7` (Xeon Platinum 8171M, Linux 6.8.0-163-generic); the Go process
used `GOMAXPROCS=2`, `GOGC=100`. Production logging remains active, redirected
to a temporary per-process file.

## Wire contract: client UDP and TCP

Each cell is **client RCODE / A answer / counted upstream UDP requests**.
Both client transports are checked independently on distinct cold names;
the ordinary/refused TCP client cases still use UDP on the upstream leg.

| Synthetic query (A/IN) | LAN UDP | LAN TCP | Public-profile UDP | Public-profile TCP |
|---|---|---|---|---|
| Ordinary | NOERROR / 192.0.2.20 / 1 | NOERROR / 192.0.2.20 / 1 | NOERROR / 192.0.2.20 / 1 | NOERROR / 192.0.2.20 / 1 |
| Selected in both profiles | NOERROR / 203.0.113.1 / 0 | NOERROR / 203.0.113.1 / 0 | NOERROR / 198.51.100.40 / 0 | NOERROR / 198.51.100.40 / 0 |
| Selected only on LAN | NOERROR / 203.0.113.1 / 0 | NOERROR / 203.0.113.1 / 0 | NOERROR / 192.0.2.20 / 1 | NOERROR / 192.0.2.20 / 1 |
| Block, static sinkhole | NOERROR / 0.0.0.0 / 0 | NOERROR / 0.0.0.0 / 0 | NOERROR / 0.0.0.0 / 0 | NOERROR / 0.0.0.0 / 0 |
| Upstream returns REFUSED (5) | SERVFAIL / — / 1 | SERVFAIL / — / 1 | SERVFAIL / — / 1 | SERVFAIL / — / 1 |

The block row is the existing \`staticASuffix\` sinkhole, not a canonical
routing-rule block action, NXDOMAIN or REFUSED. The upstream refusal is an
explicit DNS response, not packet loss or a total outage. Encrypted fallback
is off. No test crosses the host or listens on a LAN interface.

## Fixed load profile and results

Use this same LAN profile for **both future Rust runs**, each starting with
a fresh process and empty cache. Hold the CPU affinity, upstream behavior,
addresses, request schedule and timings fixed; translate only the fixture
config and process launch/readiness as required by the Rust listener. Do not
substitute a compiler-only measurement for either run. Measure the actual
resolver PID; report the number of rules it loaded, answer mismatches, timeouts,
upstream counts, and per-transport latency and peak RSS. If Rust cannot yet
execute a fixture path, report it as unsupported, not as a successful faster
answer. Only the LAN listener was loaded here; do not compare these numbers
to a public encrypted-DNS run.

- 10,000 suffix routing rules (9,998 non-matching, two selected), one static
  sinkhole suffix, one synthetic client. Rules live in memory throughout.
- A/IN only; 30% ordinary on three repeated names, 30% on unique ordinary names,
  20% selected, 10% sinkhole, 10% deliberately refused upstream. TTL 60 s.
- Eight paced workers, at most eight queries outstanding, 25 queries/s each
  with evenly staggered slots for 30 s: 6,000 requests, 4,800 UDP / 1,200 TCP.
  TCP opens one connection per query. One-second client timeout; local
  upstream timeout 500 ms. No warm-up traffic for the measured processes.
- Latency is client-observed round trip (TCP includes connect), in ms, for
  matching replies including expected SERVFAIL. Schedule lag is measured
  separately from that latency. Peak RSS is Linux \`VmHWM\` (KiB) from
  \`/proc/<resolver-pid>/status\`, read before stopping that process, including
  its startup. It is not cgroup memory, or the RSS of the load generator.

| Run | Wall s | Requests | Unexpected/timeout | NOERROR / expected SERVFAIL | Upstream UDP | Peak RSS KiB | UDP p50/p95/p99 ms | TCP p50/p95/p99 ms | Schedule lag p99 ms |
|---|---:|---:|---:|---:|---:|---:|---|---|---:|
| 1 | 29.999 | 6000 | 0 | 5400 / 600 | 2403 | 19968 | 1.610 / 2.708 / 4.464 | 1.728 / 2.835 / 4.052 | 0.137 |
| 2 | 29.997 | 6000 | 0 | 5400 / 600 | 2403 | 18304 | 1.540 / 2.536 / 2.970 | 1.605 / 2.688 / 3.600 | 0.094 |
| 3 | 29.997 | 6000 | 0 | 5400 / 600 | 2403 | 20800 | 1.446 / 2.402 / 3.033 | 1.557 / 2.586 / 3.018 | 0.088 |

The 2,403 upstream requests per run were 1,800 unique ordinary, three hot-name
misses and 600 refusals. These runs are deliberately rate-limited; they do not
measure maximum throughput.

## Coverage by deployment contract

- **LAN / HAOS — covered:** Go local-profile UDP/TCP A behavior, including the
  LAN synthetic address and a rule scoped to LAN. **Not covered:** HAOS add-on
  projection/runtime bindings, any HAOS DoH/DoT listener or encrypted upstream,
  account/client revocation, policy pull/reload and applied revision/generation/
  consumed fingerprint on both targets, upstream fallback/recovery and OpenWrt
  pool/standby failover. No client routing, browser/HTTPS acceptance or recovery
  and Telegram lanes were probed.
- **Public server — covered:** the separate plain-DNS public profile over
  localhost UDP/TCP, including its distinct synthetic answer and the LAN-only
  exemption. **Not covered:** public ingress or authentication, DoH/DoT
  (certificates, ALPN, SNI/client identity and PROXY protocol), client
  revocation, edge authorization/expiry, rule sync and reload, upstream or
  ingress failover. A plain-profile answer is not evidence that the actual
  public endpoint is reachable or correctly protected.
