# SmartDNS resolver contract

This directory is the canonical Go resolver. `scripts/smartdns-go` contains
the same Go source so the addon Docker context and the standalone systemd
build remain self contained. Change the canonical copy, mirror its `.go`
files and `go.mod`, then run both module test suites. The source parity test
rejects differing implementations in a repository checkout.

## Resolution and bounded recovery

Direct queries use `directDns` over UDP, with a TCP retry to the same endpoint
after a valid truncated response. `fallbackEnabled` enables the configured
`fallbackDns` DNS-over-TLS endpoint when a direct exchange fails, returns
SERVFAIL/REFUSED, or has invalid transaction/question/wire data. TLS verifies
the provider name associated with the configured literal IP. A real fallback
query records health; no extra per-query health probe delays the answer.
Private LAN/Tailscale/reverse names retain the external-fallback exclusion.
Deployment-owned zones are configured separately with `privateDnsSuffixes` in
`SMART_DNS_CONFIG`, for example `"privateDnsSuffixes": ["private.example"]`.
The setting protects each listed zone and all of its subdomains. It accepts DNS
suffixes, not URLs or wildcard patterns; matching ignores case and a trailing
root dot. Its default is an empty list, so no operator-owned domain is compiled
into the resolver. Project `routing.privateDnsSuffixes` from the private
infrastructure configuration when generating the resolver config. Restart the
resolver to apply a changed list; a policy-only SIGHUP does not alter it.
NXDOMAIN and NOERROR/NODATA are answers and do not trigger recovery.

Queries and connections have bounded admission. Direct DNS and proxied DoH
have independent upstream gates; a failed public upstream cannot consume the
direct resolver's slots. Socket deadlines and cancellation cover dialing,
TLS handshakes, reads, and writes. HTTP 200 alone does not count as a valid
DoH answer. DNS-over-TLS uses RFC 7858's two-octet length prefix, including
root-zone questions, fragmented reads and pipelined frames.

Cache identity includes route/profile, original question, header flags and
the complete EDNS context. Negative CNAME chains use the SOA negative TTL.
Policy changes detach old in-flight generations; their late replies cannot
populate the new cache or remove its pending lookups.

## Policy, persistence and readback

Policy selects a route by the **original QNAME**. A returned CNAME chain is
preserved as DNS data; its target does not silently select a different
egress. Explicit public rules win before the LAN-only/public-direct fallback.
The internal `openai-us:` overlay does not force public DNS direct.

The panel supplies an opaque canonical SHA-256 revision in `policy.revision`;
the corresponding startup config field is `policyRevision`. A legacy payload
without a revision receives a locally derived identifier. Only a successfully
accepted policy is reported as applied.

The resolver atomically saves accepted policy and remote clients in
`<SMART_DNS_CONFIG>.policy.json` with mode 0600 by default. When
`SMARTDNS_STATE_DIR` is set, the durable policy lives in `<dir>/policy-v1.json`
and the DNS cache defaults to `<dir>/cache-v2.json`. The standalone systemd
unit owns `/var/lib/smart-dns` through `StateDirectory=smart-dns`, keeping
`/opt/smart-dns/config.json` read-only. It restores that last accepted
state while the panel is unavailable. The snapshot is bound to the startup
base policy, its revision, hard-direct inputs and sync URL. An intentional new
base policy wins over an older snapshot. A failed durable write leaves the
running policy unchanged. Revoked account clients are removed from both the
accepted state and its durable replacement. The resolver never rewrites the
deployment-owned base/runtime configuration files.

SIGHUP reloads policy and replaces the sync loop, including URL, credentials,
interval and timeout. A cancelled old sync generation cannot apply a late
response. Listener addresses and DNS transports require a service restart.
The default DNS response snapshot is `<SMART_DNS_CONFIG>.cache.json`; set
`SMARTDNS_CACHE_FILE` to retain an explicit deployment path.

`GET /status` on the existing DoH HTTP listener requires `x-edge-auth-token`
and returns `Cache-Control: no-store`. Fields are `appliedPolicyRevision`,
`appliedAt`, `rulesCount`, `lastSyncSuccessAt`, `lastSyncError`,
`configurationFingerprint`, `policyConfigurationFingerprint`,
`policyReloadGeneration`, `policyContentHash`, `capabilities`, effective
`directDns`, `fallbackEnabled`, `fallbackDns`, and edge capability metadata.
The configuration fingerprint describes the startup config; the policy hash
describes the currently applied routing data. `policyConfigurationFingerprint`
identifies the last successfully consumed startup/HUP file. The reload counter
increments after successful HUP even when the revision is unchanged; policy-only
deploy must capture the old counter and require it to increase before accepting
readback. Status excludes client IDs,
tokens, sync URLs and rule contents. A rollout must compare the expected
revision and actual upstreams, then run fresh end-to-end DNS/HTTPS canaries.
Listener health alone does not prove DNS correctness.

## Opt-in desktop standalone listener

The desktop supervisor can start the same Go resolver with, for example:

```json
{"standaloneDns":{"dnsPort":21553,"answerMode":"local_tun"}}
```

This overlays listeners and the destination of selected answers. It does not
grant clients new permissions or replace the resolver's rule interpreter. It is
not a complete resolver configuration by itself.

By default, or with `"ruleScope":"local"`, the standalone listener uses
`internalDns` rules as before. A desktop supervisor with an already reviewed,
client-scoped policy can explicitly set `"ruleScope":"desktop"` to match
`externalDns` rows as received, without rewriting their conditions. This does
not enable any public listener, public edge selection, or public authorization.
Only matching reviewed rows select the standalone edge; unmatched names use
direct DNS rather than inheriting LAN routing fallback. Desktop scope accepts
only the supervisor's startup policy: gateway sync, durable sync restore and
policy-only reload into/out of that scope are disabled. Restart with the next
approved snapshot. The scope selector is not proof of policy authorization.

- `dnsPort` binds both UDP and TCP on `127.0.0.1` (or explicitly `"host":"::1"`).
  An optional separate `dohPort` is plaintext on the same loopback address for
  an owned local transport, not public/browser DoH. The public listeners, DoT
  and edge administration endpoints stay off in this preset.
- `upstream_only` returns the chosen upstream DNS answer without synthesis.
  It does not force any application's connection through a VPN.
- `reachable_edge` takes an explicit `edgeIPv4` and answers selected names with
  that SNI edge address. The caller must prove TCP/443 reachability from the
  actual client. Fake-IP/documentation addresses are rejected in this mode.
- `local_tun` answers selected names with `203.0.113.1` only. The caller must
  verify the owned TUN route and selected HTTPS path **before** pointing system
  DNS at the local transport. It is not a wildcard fake-IP allocator.
- `bez-smart-dns.invalid` returns `127.0.0.1` (TTL 0) in this preset only. It
  checks DNS liveness, not selected HTTPS, DoH interception, or rollback.

Existing static A overrides are rejected for standalone startup so an
inherited LAN-only address does not silently bypass the selected answer mode.
Restart the process to change listening or answer projection; the existing
policy-only reload still does not grant transport authority. Omit
`standaloneDns` to preserve the existing gateway and public resolver behavior.

An installer can check the same startup parser offline before selecting a
standalone candidate:

```bash
SMART_DNS_CONFIG=/path/to/candidate.json smartdns --check-config
```

This explicitly requires a standalone document and an enabled client for
loopback DNS. It reads only the named regular configuration file (up to 4 MiB),
then returns a single JSON record with schema version 1, the effective listen
address and ports, answer mode, rule scope, and fixed readiness name/address.
There is no socket binding, upstream query, state restore or cache write. Input
paths, rules and client identifiers are not emitted. Compare the returned
fields to the expected bundle; success does not prove that ports are free or
that real DNS, TUN forwarding, or rollback work.

## Synthetic address scope

Synthetic A answers select the TLS edge's TCP/443 path using visible SNI.
This is not a universal IP proxy. ECH, QUIC, arbitrary non-TLS traffic and
other ports do not acquire that capability from an A record. Synthetic
AAAA/HTTPS/SVCB responses are NODATA; synthetic answers never assert DNSSEC AD.

The optional UDP target map is available only when `edgeUdp.enabled` is true.
A shared source IP plus shared synthetic destination cannot distinguish
several active hostnames. Such a collision marks the IP mapping ambiguous;
`/edge-map` returns no target until those leases expire. It never silently
replaces one live hostname with another. TCP/SNI authorization is separate.

## Validation and standalone build

Run `GOMAXPROCS=2 go test -race -count=1 ./...` from each module. The tests use
local UDP/TCP/TLS/HTTP fixtures and temporary state files, without production
DNS or credentials.

The standalone binary builds with `CGO_ENABLED=0 go build -trimpath -o
<staged-binary> .` from `scripts/smartdns-go`. The deployed systemd unit uses
`/usr/local/bin/smartdns` and `/opt/smart-dns/config.json`; snapshot paths stay
inside its writable `/var/lib/smart-dns` state directory. The existing `make deploy`
target points at the retired unified deployment path and is not the forward
release procedure.
