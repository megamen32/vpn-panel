# NanoKVM DNS-only comparison

Generate on a workstation. Run one engine at a time. No router software, policy routes, packet interception or extra resident process required. Nothing here changes a device or router.

Use `example.json` as a schema. Its public key and UUID are dummy values. Keep real input and both outputs outside Git. For example, from this directory with a private, previously populated file:

```sh
chmod 600 "$HOME/nk.json"
python3 profiles.py "$HOME/nk.json" "$HOME/nk-new"
xray run -test -c "$HOME/nk-new/xray.json"
sing-box check -c "$HOME/nk-new/sing-box.json"
```

The output directory must be new. Treat diagnostics as private. Supply a literal endpoint IPv4, TCP port, UUID, Reality server name, URL-safe unpadded public key and hex short ID. Both use Vision and Chrome uTLS. For the optional comparison append route objects with separate non-overlapping suffix lists; each suffix and its children use that row's endpoint in both files. No probing or balancing.

For a hypothetical isolated LAN use the appliance's dedicated private IPv4 for `listen`, DNS port 53 (UDP and TCP), HTTPS port 443 (TCP), and an independent public resolver IPv4 on port 53. Never use the router, appliance, or a resolver forwarding back to them. Require a trusted LAN with no WAN port forwarding, isolated from untrusted clients; private binding alone cannot enforce that. Check for management port conflicts first. SOCKS stays on loopback; send domain names for selected routes. The consumer router would advertise only this DNS service. Ordinary names use upstream DNS and clients connect directly. Selected A returns the listening address; selected AAAA, HTTPS and SVCB return empty success. The edge forwards allowed visible TLS SNI to port 443 and rejects other destinations. No QUIC, ECH, DNSSEC validation of synthetic answers, client DoH bypass handling or IP-only interception. Upstream DNS uses UDP; large/truncated replies need separate testing.

## Offline evidence (Linux amd64)

`python3 -B check.py` with dnspython and release binaries on PATH. Xray 26.12.22 uses flat VLESS settings (deprecated blackhole warning); sing-box 1.12.14 official build includes `with_utls`. Pin this version for legacy inbound `sniff_override_destination`; do not substitute 1.13. The commands above passed on the single-route fixture. Only after checking the actual profiles does the test replace VLESS with a loopback SOCKS recorder. It checks apex/child A, sibling upstream A, empty selected AAAA/HTTPS/SVCB over both transports, direct local SOCKS and an unchanged ClientHello addressed to `www.selected.test:443`.

```text
xray DNS UDP/TCP, direct SOCKS, selected TLS SNI OK
sing-box DNS UDP/TCP, direct SOCKS, selected TLS SNI OK
```

No Reality handshake, multi-route load, riscv64 execution, RAM measurements or LAN changes. Compare matching build features and memory on hardware before choosing an engine.
