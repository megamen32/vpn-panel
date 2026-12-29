set -euo pipefail
TS=$(date +%Y%m%d_%H%M%S)
install -m 0755 /tmp/smart-edge /usr/local/bin/smart-edge
install -m 0644 /tmp/smart-edge.service /etc/systemd/system/smart-edge.service
NGINX_BACKUP=/etc/nginx/nginx.conf.bak.smart-edge.$TS
STREAM_BACKUP='${t.streamConfigPath}.bak.smart-edge.'$TS
STREAM_EXISTED=0
cp -a /etc/nginx/nginx.conf "$NGINX_BACKUP"
if [ -f '${t.streamConfigPath}' ]; then
  cp -a '${t.streamConfigPath}' "$STREAM_BACKUP"
  STREAM_EXISTED=1
fi
install -m 0644 /tmp/smart-edge-stream.conf '${t.streamConfigPath}'
${removeObsoleteIncludes}
if grep -Fq '# BEGIN fleet-smart-edge' /etc/nginx/nginx.conf; then
  awk '
    $0 == "# BEGIN fleet-smart-edge" { inside=1; next }
    $0 == "# END fleet-smart-edge" { inside=0; next }
    !inside { print }
  ' /etc/nginx/nginx.conf > /etc/nginx/nginx.conf.new
  install -m 0644 /etc/nginx/nginx.conf.new /etc/nginx/nginx.conf
  rm -f /etc/nginx/nginx.conf.new
fi
if ! grep -Fq "include ${t.streamConfigPath};" /etc/nginx/nginx.conf; then
  printf '
# vpn-panel Smart Edge stream routing
include ${t.streamConfigPath};
' >> /etc/nginx/nginx.conf
fi
${tproxyInstall}
install -m 0644 /tmp/smart-edge-http-redirect.conf /etc/nginx/sites-available/smart-edge-http-redirect
# A transparent Smart DNS HTTP edge already owns default_server :80 on the
# deployed VPSes. Do not add a second default server beside it.
REDIRECT_CREATED=0
if ! grep -RqsE 'listen[[:space:]]+([^;]*:)?80[[:space:]]+default_server' /etc/nginx/sites-enabled /etc/nginx/conf.d 2>/dev/null && [ ! -e /etc/nginx/sites-enabled/smart-edge-http-redirect ]; then
  ln -sf /etc/nginx/sites-available/smart-edge-http-redirect /etc/nginx/sites-enabled/smart-edge-http-redirect
  REDIRECT_CREATED=1
fi
test -x /usr/local/bin/smart-edge
if ! nginx -t; then
  cp -a "$NGINX_BACKUP" /etc/nginx/nginx.conf
  if [ "$STREAM_EXISTED" = 1 ]; then
    cp -a "$STREAM_BACKUP" '${t.streamConfigPath}'
  else
    rm -f '${t.streamConfigPath}'
  fi
  if [ "$REDIRECT_CREATED" = 1 ]; then
    rm -f /etc/nginx/sites-enabled/smart-edge-http-redirect
  fi
  ${tproxyRollback}
  nginx -t || true
  exit 1
fi
systemctl daemon-reload
systemctl enable --now smart-edge.service
systemctl reload nginx
systemctl status smart-edge.service --no-pager -n 20
printf '
--- SNI probe own ---
'
echo | timeout 10 openssl s_client -connect 127.0.0.1:443 -servername '${t.ownSni[0] || t.sshHost}' -brief 2>&1 | sed -n '1,35p'
printf '
--- SNI probe httpbin ---
'
echo | timeout 10 openssl s_client -connect 127.0.0.1:443 -servername httpbin.org -brief 2>&1 | sed -n '1,35p'
printf '
--- HTTP redirect probe ---
'
curl -sS -I --resolve httpbin.org:80:${t.publicIp} http://httpbin.org/ip | sed -n '1,8p'
