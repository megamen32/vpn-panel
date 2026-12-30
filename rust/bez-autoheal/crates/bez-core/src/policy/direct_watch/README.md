# Sites that do not answer directly

In the Smart mode of macOS direct traffic does not enter the tunnel, so the
engine cannot see that a connection hangs. This module sees it from the side:
the kernel shows the first packets of every HTTPS connection through
`/dev/bpf`. No Network Extension and no change of the traffic is needed.

1. `filter` lets through SYN, FIN, RST, TLS handshake records, pushed short
   client packets and DNS answers. Downloads stay in the kernel.
2. `stalls` reports a site after two connections within ten minutes that got
   no reply to SYN for 4 s, or no reply to ClientHello for 6 s, or a reset
   right after it, while other sites answered.
3. The name comes from SNI, or from the DNS answer when the address is silent.
4. `queue` limits the checks: one change in two minutes, longer pauses for a
   site that is down.
5. `native_cli/direct_watch.rs` asks up to eight VPN servers at once for the site and
   only then calls the usual repair: direct 0 of 2, VPN 2 of 2, a rule for 24
   hours, otherwise everything is put back.

`doubt` counts the stalls. The Chrome extension uses the same count for the
names a page asks: the browser reports a failure, the client asks the name
directly and through the VPN (`native_cli/browser/offer.rs`), and the window
offers the VPN only when both agree (without a separate way to a server, the
direct failure alone is enough). There nothing changes without a press.

Reading `/dev/bpf` needs an administrator. `bezvpn-dns smart` runs as one and
leaves `direct-stalls.json`, readable only by the person at the computer. An
account that may read the card itself (group `access_bpf`) needs no note.

Not seen: QUIC (browsers fall back to TCP), a site that hangs after its first
reply, encrypted SNI together with DNS over HTTPS inside an application.
