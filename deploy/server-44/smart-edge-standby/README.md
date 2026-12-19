# Server 44 Smart Edge standby

Independent container `vpn-smart-edge-standby`, installed from the canonical
VPN Panel checkout with `bash scripts/deploy-server44-smart-edge-standby.sh --apply`.
`--check` builds and validates without installing. It copies protected policy,
transport and proxy users from the active HAOS app without printing them.

DNS: `10.77.0.40:2053` TCP/UDP; transparent TLS: `:2443`;
regional HTTP: world `23125`, Finland `23126`, US `23127`, Germany `23128`,
Russia `23130`. Authenticated proxy ports use **+40000** (`63125` etc.),
adapted consistently in generation, validation and container health checks.
Clash control stays loopback `127.0.0.1:19095`; internal proxy is `:24128`.
The DNS edge answer remains `203.0.113.1` for router translation.

The standby uses the same explicit `gateway` / `smart` / `dns_only` routing
settings as the HAOS image. Existing options without these keys receive those
defaults; existing listeners and independent upstreams are not changed. The
shared entrypoint rejects unsupported combinations before starting services.

This deployment changes neither the router nor the existing server44 Xray,
sing-box or Telegram interception. Telegram interception is disabled inside
the new container. Router failover must independently prove any reused lane.
Container health checks listener/process readiness; actual upstream availability
requires DNS, TLS and regional payload probes before selecting this standby.

Data stays in root-only timestamped directories beneath
`/etc/vpn-panel/smart-edge-standby/`. Existing standby containers are retained
with a timestamp before replacement. Failed installation automatically restores
the previous container. Successful deployment prints the matching rollback;
for a first installation rollback is `sudo docker rm -f vpn-smart-edge-standby`.
Never remove protected data backups merely to perform a rollback.

## Installation evidence, 2026-10-27

Image `local/vpn-smart-edge-standby:20261027T164729Z`, ID
`sha256:52be51da5440d071c594c95ce8298a6571900d474f35a6901a378dd8021059aa`.
Data `/etc/vpn-panel/smart-edge-standby/incoming-20261027T164729Z`.
Health ready, restart count zero, OOM false, memory 20.88 MiB of 2 GiB
immediately after startup and payload probes. Docker restart policy provides
autostart; existing legacy services were left running.

From server100, DNS on port2053 answered `chatgpt.com -> 203.0.113.1`;
TLS via2443 reached `https://chatgpt.com/backend-api/codex/responses` with
HTTP405 in0.514s (GET on POST endpoint). Discord gateway HTTPS through world,
Finland and US proxies returned HTTP200 in0.288s,0.166s and2.606s.
Germany proxy timed out after4s; this is upstream degradation, not a passed
regional canary. Router automatic switching and real Codex streaming require
separate integrated proof.


## Shared Bez AI AutoHeal (2026-11-25)

Standby builds install Python 3 and import the same canonical
route_health_core.py and openai_route.py as HAOS and the Bez client.
The OpenAI selector uses stability, not a mandatory US preference. Existing
legacy identifiers are retained for compatibility. Native Telegram and other
regional selectors still have their independent protocol-specific controllers.

The existing standby container was updated in place from 8da7dd6 because
the router temporarily selected the standby during the image-replacement guard.
The code-only derived image local/vpn-smart-edge-standby:bez-shared-8da7dd6
was built and verified read-only against the actual 17 configured lanes.
Four lanes answered the preflight. During the in-place update the container
restarted once; the original data and container identity were retained.
The resulting core SHA256 is d754d06441c92c3c84237e3718a555b15a52cbe23c6eb0ca778da1037e0f4b16.
The new controller selected de-panel-auto, reported verified availability,
and the actual standby HTTP consumer on port 24128 returned HTTP 200 in 399 ms.
The previous runtime scripts are backed up under
/data/deploy-backups/bez-shared-20261125T122240Z.
The updated writable container layer survives ordinary restarts; use the
new image or the updated Dockerfile on recreation, not the old base image.
The primary HAOS was not restarted by this standby rollout.
