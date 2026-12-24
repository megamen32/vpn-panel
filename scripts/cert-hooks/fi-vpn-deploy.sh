#!/bin/sh
set -eu
test "${RENEWED_LINEAGE:-}" = /etc/letsencrypt/live/fi-vpn.example.com || exit 0
openssl x509 -in "$RENEWED_LINEAGE/fullchain.pem" -noout -checkend 86400
nginx -t
/usr/local/bin/xray run -test -config /etc/vpn-panel/hysteria2.json
systemctl reload nginx
systemctl try-restart vpn-hysteria2.service
systemctl is-active --quiet vpn-hysteria2.service
