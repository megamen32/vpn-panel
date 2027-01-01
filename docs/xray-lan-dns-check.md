# Xray-only Smart DNS: isolated LAN check (2026-12-31)

**Decision:** Xray alone handled the requested static LAN DNS policy on the
stand. No separate Rust resolver is needed for these four cases. It still
needs an independently configured path to the synthetic address. This is
not approval to replace Go on a deployed gateway.

`bez-router-xray` demonstrated a temporary TCP transport, not this DNS
contract. Its dnsmasq-only conclusion did not establish DNS on both client
transports, local blocking or outage behavior. This check uses **Xray
26.12.22, cb0b20e, Linux amd64**: the version named in the handoff and
[the NanoKVM build pin](../deploy/nanokvm/build.sh). The router trial summary
does not include a binary receipt; same-version attribution to that trial
is from the handoff, not a byte-for-byte match. The
[previous NanoKVM fixture](../deploy/nanokvm/compare/README.md) already checked
visible TLS SNI through a recorder. This check adds counters, the routed
documentation address and a live-to-stopped local VLESS peer. It does not
change the earlier router limitations or test any router again. DNS over
UDP to a LAN listener does not prove that the router can tunnel UDP traffic.

## UDP/TCP results

`D` and `T` are DNS requests observed at the direct and tunnel-side upstream
sockets, respectively, per client query. Both counters stayed in service
during the outage; only the VLESS peer stopped. Client DNS cache was disabled.

| Peer | Probe | Client UDP | Client TCP |
| --- | --- | --- | --- |
| Up and down | Ordinary `ordinary.test` A | `NOERROR`, `192.0.2.10`; D=1 (UDP), T=0 | Same answer; D=1 (TCP), T=0 |
| Up | Selected `selected.test` A | `NOERROR`, `203.0.113.1`; D=0, T=0; TCP target reached through peer (1 hit) | Same answer and path (1 hit) |
| Down | Selected `selected.test` A | Same synthetic answer; D=0, T=0; TCP target not reached (0 hits) | Same answer and outage behavior |
| Up and down | Selected AAAA / SVCB / HTTPS | `NOERROR`, empty answer; D=0, T=0 for each | Same |
| Up and down | Blocked `blocked.test` A / HTTPS | `NXDOMAIN`; D=0, T=0 for each | Same |
| Up | Tunnel DNS control `tunnel.test` A | `NOERROR`, `198.51.100.20`; D=0, T=1 (TCP) | Same |
| Down | Tunnel DNS control `tunnel.test` A | `SERVFAIL`; D=0, T=0 | Same |

The selected A response is intentionally independent of tunnel health. Its
no-leak result is not by itself proof against fallback from a tunneled DNS
lookup. The separate `tunnel.test` control made a real query through the peer
when up and failed with the direct resolver still available when down. The
stand also confirmed `ip route get 203.0.113.1` selected the local route in
the namespace. It connected to the **address from the DNS reply**, not to the
target's listening address. The target recorded the TCP token from the peer's
fixture-only source address. This proves the configured TCP path in the
namespace, not OpenWrt forwarding, TLS validation or browser acceptance.

## Reproduce

Use the official v26.12.22 Linux amd64 release executable. Its
`Xray-linux-64.zip` matched release SHA-256
`70d9c5eaee8950b117c1a00ee118ae1e65d3bfd4217c7447a4b37b0cb9d7d34e`.
Run from the repository root with Linux user/network namespaces, `ip`,
Python 3 and dnspython installed. Pass an absolute path to the executable:

```sh
unshare -Urn sh -ec '
  ip link set lo up
  ip address add 203.0.113.1/32 dev lo
  ip route get 203.0.113.1
  python3 -B deploy/nanokvm/compare/check_lan_dns.py "$1"
' sh /absolute/path/to/xray
```

The check generates only disposable fixture configs. A dual-transport
`dokodemo-door` feeds the Xray `dns` outbound. Its ordered rules return
RCODE 3 for the blocked name, hijack selected A to `dns.hosts`, return
empty success for other selected types and pass ordinary DNS to the direct
socket. For the tunnel control, a domain-matched TCP nameserver has its own
tag routed only to VLESS, with `disableFallbackIfMatch: true`. The client has
a direct fallback nameserver available for unmatched names, so the outage
check does not simply remove all direct DNS. The fixture peer's narrow
loopback permissions are not a production config.

## Go comparison and remaining evidence

The LAN contract calls for an ordinary upstream answer, a locally routed
synthetic address with no competing address or HTTPS/SVCB hints, a local
NXDOMAIN for a blocked rule and no direct leak on a tunnel-required path.
Xray expressed those outcomes with the config above. This compares with the
Go LAN **contract**, not a claim that every Go branch does this: in the
[Go resolver](../deploy/haos/transparent-smart-edge-addon/smartdns/main.go)
synthetic A and empty AAAA/SVCB/HTTPS return before upstream lookup, whereas
the non-synthetic proxy lookup can try direct UDP after its encrypted
upstreams fail. The outage behavior here is intentional policy, not a reason
to copy that fallback.

No missing DNS rule was found for the static case. Dynamic suffix-to-address
mapping and recovery of the original destination on the LAN edge were not
tested. Neither was passing arbitrary non-A/AAAA requests to the tunneled
upstream: this Xray version's DNS `hijack` only handles A and AAAA. If a
common Rust prototype later needs tunnel-only forwarding of other types,
the missing behavior to prototype is **forward the original typed question
over the selected egress, retain that egress on failure and return SERVFAIL
rather than retrying directly**. If the requirement is only to suppress such
records for synthetic names, an Xray local return already does that. No
resolver or encrypted DNS was implemented.

**Not covered:**

- **Real LAN and clients:** router DNS forwarding/rebind and the actual
  synthetic-destination route, upstream truncation/retry and broader DNS
  semantics, browser default local-network permissions, valid site TLS and
  the connectivity check on the active client network. No router-architecture
  RAM, throughput, boot or sustained-load evidence was collected here.
- **Public/server:** public DNS, DoH/DoT, client identity and revocation
  (including DoT SNI), authentication on edge/status APIs, public profiles,
  ingress and upstream/cache recovery. This result cannot replace the
  server's Go service or establish Reality interoperability.
- **HAOS/standby:** Supervisor add-on packaging, transparent TLS edge and
  independent DNS upstreams on both targets, shared router-pool ownership and
  failover, authenticated policy revision/reload-generation/runtime-fingerprint
  readback, and preservation of the Telegram TPROXY and recovery lanes.
