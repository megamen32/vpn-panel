# Transparent Smart Edge add-on

The private VPN Panel repository is the canonical source for the add-on code:
Go adapters under `smartdns/` and `smartedge/`, `rootfs/`, `Dockerfile`, tests,
and the shared Rust policy under `rust/bez-autoheal` are edited there.

The release path is **private canonical source → audited public VPN Panel
mirror → image publisher**. Private-repository Actions are disabled. The
enabled workflow in `megamen32/vpn-panel` publishes an image only through an
explicit manual run on `main` with publication selected. Pull-request and push
builds validate source without publishing it.

`megamen32/haos-smart-edge-addons` owns HAOS Store metadata and retains a
matching compatibility source snapshot. It is not a second image publisher.
Advance its version only after the reviewed image and digest are available.
Runtime policy and transport credentials remain in private app data.

This local HAOS add-on runs the existing VPN Panel `smartdns-go` resolver,
Smart Edge, and a pinned statically linked sing-box `1.13.14` together.
SmartDNS selects configured domains and synthesizes the router LAN address;
the TCP edge reads TLS SNI and opens an HTTP `CONNECT` tunnel through the
add-on's loopback-only sing-box listener.

Route and repair decisions use the shared Rust `bez-domain` core through
`bez-plan`. Go, Python and shell retain their existing measurement and effect
boundaries; no additional healing daemon is introduced. The image build stages
the Rust workspace and shared adapter from one exact Git commit with
`scripts/stage-infrastructure-planner.py`, then builds the planner with pinned
Rust 1.82. The generated `shared-autoheal` directory is build input, not a
second source tree to edit. See the
[owner matrix](../../../rust/bez-autoheal/docs/shared-autoheal-owners.md) for
the distinct regional, OpenAI, Codex and local-repair contours.

`/data/config.json` is the durable, panel-rendered SmartDNS policy. On first
boot only, a direct-only safe default is created there. Each start writes
listener/proxy overrides to `/data/runtime-config.json` without modifying the
durable policy.

After an atomic policy update, send `SIGHUP` to `smartdns` to reload its routing
rules without restarting the add-on or interrupting the TLS edge, sing-box, or
active consumer sessions. Only the policy-owned routing fields are refreshed;
listener addresses, upstream transports, and transient edge authorizations stay
with the running runtime. A running add-on exposes `/run/smartdns-policy-reload`;
deployment tooling must require that marker before sending the signal.

The transport is intentionally not bundled: `/data/singbox.json` contains the
real VLESS leaves plus the `de-regional` and `us-regional` sing-box `urltest`
groups. Each group probes its members and automatically selects a reachable,
low-latency transport. To import both complete groups from the server-44
config without printing credentials:

```bash
/usr/bin/prepare-singbox-config.sh /data/server44-source.json de-regional /data/singbox.json 23128 us-regional
```

The importer writes mode `0600` and runs `sing-box check` before replacing the
destination. With the default staging ports, an absent file produces an
explicit `staging-no-transport` health state while DNS/edge listeners remain
testable. `require_singbox_config: true`, DNS port `53`, or edge port `443`
turns absence into a startup/health failure.

LAN proxy lanes (memorable ports, WAN twin = port + 10000):

| lane | LAN port | WAN port | outbound |
| --- | --- | --- | --- |
| world-auto | 3125 | 13125 | `world-auto` (urltest over DE/FI/US) |
| fin | 3126 | 13126 | `fi-helsinki` |
| us | 3127 | 13127 | `us-regional` |
| de | 3128 | 13128 | `de-regional` |
| ru | 3130 | 13130 | `direct` |

The sing-box internal port (23128) and the transparent edge port are unchanged.

Deploy order matters: update the add-on first, then re-apply the router
firewall. The router preflight requires the new lanes to be listening on HAOS
(`3125`, `3126`, `13125`, `13126`), so it aborts without touching the router
while the add-on still serves the old map. The lane map itself is applied by
running the router script in its `--apply` mode:

```bash
ssh root@10.77.0.10 "sh -s -- '--apply' '10.77.0.12' '10.77.0.10' '10.77.0.0/24' '203.0.113.1' ''" \
  < deploy/router/transparent-smart-edge/apply.sh
```

Normal Smart Edge traffic uses `world-auto`, a 30-second health-checked group
flattened from all VPN2/DE, Finland, and VUSA/US transports. The transparent
Telegram TPROXY inbound uses the same members through `telegram-auto`, with a
Telegram-specific `t.me/s/telegram` probe; the validator rejects a
TPROXY-enabled runtime that lacks that explicit route. Telegram web domains
arriving through `transparent-edge-http` use the same group, so `t.me/s` does
not remain pinned to the normal DE default route.

The shipped options use staging ports `1053` and `10443`. The default
`edge_ipv4` remains `10.77.0.10`, so clients keep connecting to the router.
After AdGuard and
Nginx Proxy Manager release their listeners, change `dns_port` to `53` and
`edge_port` to `443`. The router can then keep advertising `10.77.0.10` for
DNS and statically forward DNS/TCP edge traffic to `10.77.0.12`.

For the active Store app `00000000_bezrabotnyi_transparent_smart_edge`, follow
the [image update and recovery procedure](../../../docs/operations/20261213-haos-shared-autoheal-image-update.md).
Publish and verify the image before changing Store metadata, capture an
app-scoped backup, and use the normal Supervisor app update. Verify the actual
image, embedded planner revision and readiness afterward. Keep existing
options, policy and transport data; a new YAML default is not an instruction
to overwrite installed options.

`scripts/deploy-haos-transparent-smart-edge.sh --update-live` remains a broader
legacy transport/config migration. It re-applies options, policy and transport
and must not be used as a binary-only image refresh. Its local-source rollback
does not establish an image downgrade for the current Store app. `--staging`
is for a not-yet-cut-over installation, not the existing Store app.

## SmartDNS cache improvements

The HAOS SmartDNS cache holds up to 50,000 entries and 64 MiB of stored DNS
payload/key data. Individual replies over 8 KiB bypass the cache. LRU eviction,
in-flight request coalescing, RFC 2308 SOA-bounded negative caching, and
refresh-ahead for frequently used entries are enabled. Statistics (`entries`,
`bytes`, `hits`, `misses`, `coalesced`, `refreshes`, `evictions`) are logged every
five minutes without query names. Cache snapshots are written atomically to
`/data/smartdns-cache-v1.json` with `0600` permissions; records and their
remaining TTLs survive restarts only when the complete config fingerprint
matches. Policy reloads invalidate the in-memory cache, and responses from an
earlier policy generation cannot refill it.

The snapshot location is configurable through `SMARTDNS_CACHE_FILE`; the
config path itself remains configurable through `SMART_DNS_CONFIG`.

## Routing role

This image and the server 44 standby share the LAN gateway adapter. Their
supported settings are `routing_profile: gateway`, `routing_policy: smart`
and `dns_integration: dns_only`. Omitted settings default to these values.
`dns_only` means clients point their DNS at the LAN service; there is no new TUN
or host DNS takeover. Existing forwarding for selected synthetic destinations
and the two independent upstream configurations are unchanged.

The shared planner validates the configuration before either image starts any
services. `/usr/bin/run.sh --check-routing-profile` validates the mounted options
without starting services. Standalone, DNS+TUN and Full are not supported by
this adapter: it rejects them rather than silently falling back to Smart.

Home Assistant exposes only that supported tuple. If an earlier UI saved
`routing_policy: full` (or a different role/integration), check the saved
options and explicitly restore the supported values before starting the add-on.
Neither a config check nor the startup guard rewrites those values; migrate
only the conflicting keys, keeping DNS binds, upstreams and other options.

The legacy Go resolver can default unmatched DNS names to the proxy via
`localDefaultRoute`. That is a DNS-answer policy, retains direct exceptions,
and can be replaced by synchronized policy. It is not a full network tunnel:
the selected synthetic address reaches the existing TLS forwarding path,
not arbitrary destination IPs, protocols or traffic that bypasses DNS.
A real gateway Full mode requires a separate LAN traffic adapter and tests
for ingress scoping, routing, and rollback without taking over the host.

## DoH upstream circuit breaker

After three consecutive DoH transport failures, the failed upstream is bypassed
for 30 seconds. Queries continue through the backup DoH resolver and then the
direct UDP fallback; one retry after the cooldown checks for recovery. This
reduces repeated delays caused by upstream transport errors such as unexpected
EOF.

## Building on a plain machine

Go checks validate the resolver and network adapters; shared policy checks
also require Rust. The following commands run from this add-on directory and
do not require HAOS or change the default Rust toolchain:

```bash
(cd ../../../rust/bez-autoheal && cargo +1.82.0 test --locked -p bez-domain -p bez-plan)
(cd smartdns && go vet ./... && go test -race ./...)
(cd smartedge && RUSTUP_TOOLCHAIN=1.82.0 go test -race ./...)
(cd smartdns && gofmt -l .)
./tests/options-false.test.sh
bash ./tests/routing-profile.test.sh
```

The Codex adapter fixtures use the real planner. `BEZ_PLAN_TEST_BIN` may point
to an already built matching native executable; otherwise the fixture builds
it from the shared workspace. A missing dependency is a failed check.

`Dockerfile` remains the release build, using pinned Rust and Go builder
stages. From the repository root,
`scripts/build-haos-addon-image.sh` can create a local validation image from
`BEZ_SOURCE_REVISION=<exact-commit>` and stage its matching shared core. The
public manual workflow is the publishing entrypoint. Record both the private
source/export receipt and the public build commit; the planner's embedded
source revision must match the commit actually staged for that image.
