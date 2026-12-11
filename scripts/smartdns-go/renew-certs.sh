#!/usr/bin/env bash
set -euo pipefail

# The public edge (HAOS) serves the public DoH and DoT with the wildcard
# certificate of the DNS zone. The lineage is the DNS-01 one: it renews
# without touching port 80 and it does not depend on the shared fleet
# certificate. The certificate of the edge is delivered into the add-on data
# directory and the add-on is restarted, so the resolver picks the new one up.
dot_lineage="/etc/letsencrypt/live/vpn-smartdns-dot"
legacy_lineage="/etc/letsencrypt/live/dns.example.com"
cert_target="${VPN_SMARTDNS_CERT_TARGET:-/opt/smart-dns/certs}"
haos_host="${VPN_PANEL_HAOS_HOST:-root@10.77.0.12}"
haos_port="${VPN_PANEL_HAOS_PORT:-2228}"
haos_container="app_00000000_bezrabotnyi_transparent_smart_edge"
haos_slug="00000000_bezrabotnyi_transparent_smart_edge"
haos_user="${VPN_PANEL_HAOS_SSH_USER:-vpnuser}"

# The hook runs as root, but the key to the edge belongs to the service user.
haos_ssh() {
    sudo -n -u "$haos_user" ssh -o BatchMode=yes -o StrictHostKeyChecking=no \
        -o ConnectTimeout=15 -p "$haos_port" "$haos_host" "$@"
}

# push_to_haos delivers the certificate to the edge. A failure here must not
# break the renewal: the previous certificate stays valid until it expires and
# the next attempt of the deployment can deliver it again.
push_to_haos() {
    haos_ssh "docker exec '$haos_container' mkdir -p /data/certs" || {
        printf 'hook: the edge is unreachable, the certificate was not delivered\n' >&2
        return 0
    }
    haos_ssh "docker exec -i '$haos_container' sh -c 'umask 077; cat > /data/certs/dot-privkey.pem'" \
        <"$cert_target/dot-privkey.pem" || return 0
    haos_ssh "docker exec -i '$haos_container' sh -c 'umask 022; cat > /data/certs/dot-fullchain.pem'" \
        <"$cert_target/dot-fullchain.pem" || return 0
    # The add-on only has to restart when it serves the public profile.
    if haos_ssh "docker exec '$haos_container' sh -c 'grep -q publicDoHListen /data/runtime-config.json'" 2>/dev/null; then
        haos_ssh "ha apps restart '$haos_slug' >/dev/null" || true
    fi
}

case "${RENEWED_LINEAGE:-}" in
    "$dot_lineage")
        install -d -m 0750 -o root -g vpnuser "$cert_target"
        install -m 0644 -o root -g vpnuser "$dot_lineage/fullchain.pem" "$cert_target/dot-fullchain.pem"
        install -m 0640 -o root -g vpnuser "$dot_lineage/privkey.pem" "$cert_target/dot-privkey.pem"
        if systemctl is-enabled smart-dns.service >/dev/null 2>&1; then
            systemctl restart smart-dns.service
        fi
        push_to_haos
        ;;
    "$legacy_lineage")
        install -d -m 0750 -o root -g vpnuser "$cert_target"
        install -m 0644 -o root -g vpnuser "$legacy_lineage/fullchain.pem" "$cert_target/fullchain.pem"
        install -m 0640 -o root -g vpnuser "$legacy_lineage/privkey.pem" "$cert_target/privkey.pem"
        if systemctl is-enabled smart-dns.service >/dev/null 2>&1; then
            systemctl restart smart-dns.service
        fi
        ;;
esac
