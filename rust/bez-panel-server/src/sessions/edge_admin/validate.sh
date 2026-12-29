set -euo pipefail
systemctl is-active smart-edge.service
nginx -t
printf 'httpbin via edge: '
curl -4 -fsS --resolve httpbin.org:443:${t.publicIp} https://httpbin.org/ip
printf '
http redirect: '
curl -sS -I --resolve httpbin.org:80:${t.publicIp} http://httpbin.org/ip | sed -n '1,2p'
