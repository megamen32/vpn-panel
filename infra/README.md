# Infrastructure Index

This directory contains documentation for the new infrastructure
(vpn2, vusa, server-100, OpenWrt router) as of 2026-06-22.

## Files

- [SERVERS.md](SERVERS.md) — current state of each server (versions, hostname, services, ports)
- [PROXIES.md](PROXIES.md) — proxy chain: router haproxy → server-44/server-88/vusa
- [CERTIFICATES.md](CERTIFICATES.md) — Let's Encrypt cert setup (DNS-01 + HTTP-01)
- [RUNBOOK.md](RUNBOOK.md) — how-tos for common operations

## Quick reference

| Component | IP / DNS | Role |
|-----------|-----------|------|
| vpnuser-server-100 | 192.0.2.17 / 10.77.0.11 | Panel, OpenWrt port forward target, reg.ru API origin |
| OpenWrt router | 10.77.0.10 | HAProxy (LAN proxy), DNS hijack for `*.example.com` |
| server-44 | 10.77.0.40 | sing-box 1.13.14 (HTTP+SOCKS on 3128/1080) |
| server-88 | 10.77.0.41 | Xray 26.6.1 (HTTP+SOCKS on 3128/1080) |
| vpn2 (DE) | 192.0.2.15 / vpn2.example.com | Xray 26.6.1, 11 inbounds, primary VPN |
| vusa (USA) | 192.0.2.10 / vusa.example.com | Xray 26.6.1, mirror of vpn2 (new, 2026-06-22) |

## Recent changes (2026-06-22)

1. **vusa (USA) provisioned**: New VPS, Xray 26.6.1, mirror of vpn2 structure
2. **DNS-01 cert flow**: Unified script `scripts/issue-vps-cert.sh` for all VPSes
3. **reg.ru DNS A record** for `vusa.example.com` → 192.0.2.10
4. **Centralized config + deploy**: `scripts/deploy-all.sh` + 4 panel API endpoints
5. **Auth proxy on vpn2**: HTTP+SOCKS+TLS+basic/password auth (root/<see /etc/vpn-panel/secure.json on server-100>)

## Open issues

- **OpenWrt DNS hijack** for `*.example.com` (returns 192.0.2.17). Workarounds:
  - Specific entries in OpenWrt dnsmasq for non-192.0.2.17 hosts (e.g., vusa)
  - Or /etc/hosts on server-100 (current workaround for server-100 only)
- **reg.ru NS wildcard bug**: `*` records return server-100 IP for all subdomains, even
  when specific A records exist in their DB. This breaks DNS-01 cert for any non-server-100
  host; those VPSes use HTTP-01 instead (see [CERTIFICATES.md](CERTIFICATES.md)).
