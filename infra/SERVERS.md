# Server States (as of 2026-06-22)

> Current client contract: Smart DE, Full DE, Smart US, and Full US enter on
> `192.0.2.17:443`; server-100 ports 23444-23447 are HAOS-only internal
> relay inbounds.

## vpnuser-server-100 (this host, panel)

- **OS**: Ubuntu 22.04
- **LAN**: 10.77.0.11 (MGTS), 10.77.4.52 (Beeline)
- **Public**: 192.0.2.17
- **Panel**: autovpnallowip.service → `node /home/vpnuser/apps/vpn-panel/dist/server.js`
- **Local listen**: 127.0.0.1:3129
- **Public**: `vpn.example.com` (nginx vhost on 443)
- **OpenWrt DNS hijack** for `*.example.com` → 192.0.2.17
- **SSH**: port 22104 (key: `/home/vpnuser/.ssh/id_rsa`)
- **Pinned**: WHITELISTED in reg.ru DNS API
- **Scripts**:
  - `scripts/deploy-all.sh` — push configs to all 4 backends
  - `scripts/issue-vps-cert.sh` — issue/renew LE certs (DNS-01) for all VPSes
  - `scripts/cert-hooks/regru_api.py` — reg.ru DNS API client
- **Endpoints**:
  - `POST /api/admin/deploy/{vpn2|server-44|server-88|router|all}`
  - `GET /api/admin/deploy/status`
  - `POST /api/admin/cert/sweb` (auth: Bearer CERT_HOOK_API_KEY)

## OpenWrt router (10.77.0.10)

- **OS**: OpenWrt 24.10.2 on ramips/mt7621 (mipsel_24kc)
- **Services**:
  - haproxy 3.0.16-r1 (TCP load balancer on LAN)
    - `proxy_in` frontend: 0.0.0.0:3128 → backends (s1=10.77.0.40:3128, s2=10.77.0.41:3128, s4=10.77.0.12:3128 [disabled], s3=192.0.2.15:3128 [down])
    - `socks_in` frontend: 0.0.0.0:1080 → backends (s1=10.77.0.40:1080, s2=10.77.0.41:1080)
  - dnsmasq: DNS hijack for `*.example.com` → 192.0.2.17
- **Config**: `/etc/haproxy.cfg` (canonical copy: `deploy/router/haproxy/haproxy.cfg`)

## server-44 (10.77.0.40)

- **OS**: Ubuntu 22.04 (assumed, wasn't directly checked)
- **sing-box**: 1.13.14 (`/usr/local/bin/sing-box`)
- **Service**: `sing-box.service` (active, systemd)
- **Inbounds**:
  - `in-http-all`: 0.0.0.0:3128 (HTTP proxy)
  - `in-socks-local`: 127.0.0.1:1080 (SOCKS, internal)
  - `in-socks-lan`: 0.0.0.0:1080 (SOCKS, LAN)
  - `in-http-smart`: 0.0.0.0:3129 (HTTP, smart proxy)
- **Multi-outbound**: 5x vless (reality, ws, httpupgrade, grpc, cdn-ws) + selector "proxy" (default: de-reality)
- **Cert**: NO TLS (backends are 127.0.0.1, behind server-88 nginx/HAProxy)
- **Config**: `/etc/sing-box/config.json` (canonical: `deploy/server-44/sing-box/config.json`)

## server-88 (10.77.0.41)

- **OS**: Ubuntu 22.04
- **Xray**: 26.6.1 (`/usr/local/bin/xray`)
- **Service**: `xray.service` (active, systemd)
- **Inbounds**:
  - `in-http-all`: 0.0.0.0:3128 (HTTP proxy)
  - `in-socks-local`: 127.0.0.1:1080 (SOCKS, internal)
  - `in-socks-lan`: 10.77.0.41:1080 (SOCKS, LAN) [UDP enabled]
  - `in-http-smart`: 0.0.0.0:3129 (HTTP, smart proxy)
  - `in-socks-discord-udp`: 10.77.0.41:1081 (SOCKS, UDP for discord bot)
- **Multi-outbound**: 7x vless (xhttp-h2, xhttp, direct-ws, httpupgrade, grpc, cdn-ws, reality) + balancer "proxy" (leastPing) + vpn-xudp for UDP
- **Config**: `/usr/local/etc/xray/config.json` (canonical: `deploy/server-88/xray/config.json`)

## vpn2 (192.0.2.15, **DE primary**)

- **OS**: Ubuntu 22.04.5
- **DNS**: `vpn2.example.com`
- **Hostname**: `vpn2.example.com` (set 2026-06-22)
- **Xray**: 26.6.1 (`/usr/local/bin/xray`)
- **Service**: `xray.service` (active, systemd, with `SupplementaryGroups=proxy`)
- **Cert**: `/etc/letsencrypt/live/vpn2.example.com/` (LE DNS-01, renewed 2026-06-22, expiry 2026-09-20, serial `5dfb...24b76a`)
- **Inbounds (11)**:
  | tag | listen | port | proto | sec | notes |
  |-----|--------|------|-------|-----|-------|
  | de-reality | 0.0.0.0 | 23443 | vless | reality | SNI=ya.ru, publicKey=wtiGwXE8... |
  | de-xhttp | 127.0.0.1 | 20080 | vless | none | via nginx on 443 |
  | de-cdn | 127.0.0.1 | 20081 | vless | none | via nginx, CF DNS-only cdn.example.net |
  | de-cdn2 | 127.0.0.1 | 20084 | vless | none | via nginx, CF DNS-only cdn2.example.net |
  | de-grpc | 127.0.0.1 | 20082 | vless | none | via nginx, gRPC |
  | de-httpupgrade | 127.0.0.1 | 20083 | vless | none | via nginx, HTTPUpgrade |
  | de-direct-ws | 127.0.0.1 | 20085 | vless | none | via nginx, direct WS |
  | de-xhttp-h2 | 0.0.0.0 | 28443 | vless | tls | XHTTP stream-up H2, direct TLS, cert=LE |
  | api | 127.0.0.1 | 10085 | dokodemo | - | Xray stats API |
  | auth-http | 0.0.0.0 | 3128 | http | tls | TLS + basic auth, root/<see /etc/vpn-panel/secure.json on server-100> |
  | auth-socks | 192.0.2.15 | 1080 | socks | tls | TLS + password auth, same creds, UDP |
- **Cert perms**: `/etc/letsencrypt/{live,archive}` owned by root:proxy (mode 750), Xray runs as `nobody` with `SupplementaryGroups=proxy` for read access
- **Cert renewal**: `certbot.timer` (every ~12h check, renews at 30d before expiry)
- **Config**: `/usr/local/etc/xray/config.json` (canonical: `deploy/vpn2/xray/config.json`)

## vusa (192.0.2.10, **USA secondary** — NEW 2026-06-22)

- **OS**: Ubuntu 22.04.1 LTS, kernel 5.15.0-43-generic
- **DNS**: `vusa.example.com` (A record added via reg.ru)
- **Hostname**: `vusa.example.com` (set 2026-06-22)
- **Root password**: `<see /etc/vpn-panel/secure.json on server-100>` (set 2026-06-22)
- **Xray**: 26.6.1 (`/usr/local/bin/xray`)
- **Service**: `xray.service` (active, systemd, with default `User=nobody`)
- **Cert**: `/etc/letsencrypt/live/vusa.example.com/` (LE cert via HTTP-01, valid until 2026-09-20, serial 5fa8...)
- **Inbounds (5, subset of vpn2)**:
  | tag | listen | port | proto | sec | notes |
  |-----|--------|------|-------|-----|-------|
  | de-reality | 0.0.0.0 | 23443 | vless | reality | SNI=www.google.com (US site), publicKey=2W3BxIHQHEM5DtpLj57K7NUn4rdfUPI7QTkMFiFmMEU |
  | api | 127.0.0.1 | 10085 | dokodemo | - | Xray stats API |
  | de-xhttp-h2 | 0.0.0.0 | 28443 | vless | tls | XHTTP stream-up H2, direct TLS, cert=LE |
  | auth-http | 0.0.0.0 | 3128 | http | tls | TLS + basic auth, root/<see /etc/vpn-panel/secure.json on server-100> |
  | auth-socks | 192.0.2.10 | 1080 | socks | tls | TLS + password auth, same creds, UDP, bound to public IP only (avoid clash with whitetransportd on 127.0.0.1:1080) |
- **Not yet on vusa (skipping for simplicity, can add later)**:
  - de-xhttp, de-cdn, de-cdn2, de-grpc, de-httpupgrade, de-direct-ws (all require nginx with SNI routing)
- **Cert perms**: cert owned by root:proxy (vpn2 pattern), key mode 0640, fullchain 0644; nobody user in proxy group via `SupplementaryGroups=proxy` systemd drop-in
- **Hook setup**: `/opt/cert-hooks/regru-{auth,cleanup}-hook.sh` (deployed by `issue-vps-cert.sh`, used by DNS-01 method)
- **Cert renewal**: `certbot.timer` (auto-renews 30d before expiry; uses HTTP-01 since DNS-01 broken by reg.ru NS wildcard bug — see [CERTIFICATES.md](CERTIFICATES.md))
- **Config**: `/usr/local/etc/xray/config.json`
- **Reality public key (NEW, not in panel)**: `2W3BxIHQHEM5DtpLj57K7NUn4rdfUPI7QTkMFiFmMEU`
- **Reality private key (NEW, on vusa only)**: `<see /etc/vpn-panel/secure.json on server-100>`

## Server comparison

| Feature | vpn2 (DE) | vusa (USA) |
|---------|-----------|------------|
| Hostname | vpn2.example.com | vusa.example.com |
| Cert | LE DNS-01 (renewed) | LE HTTP-01 (DNS-01 broken by reg.ru NS wildcard) |
| Reality SNI | ya.ru (RU site) | www.google.com (US site) |
| Reality keys | wtiGwXE8... (old) | 2W3BxIHQHEM... (new, separate) |
| Public ports | 23443, 28443, 3128, 1080 | 23443, 28443, 3128, 1080 |
| Backend ports (127.0.0.1) | 10085 (api), 20080-20085 (nginx) | 10085 (api) only |
| Nginx | Yes (vpn2-front) | No |
| Auth proxy creds | root / <see /etc/vpn-panel/secure.json on server-100> | root / <see /etc/vpn-panel/secure.json on server-100> |
| Panel secure.json | server_configs.de.* | (not in panel yet) |
