install -m 0644 /tmp/00-tproxy-http.conf /etc/nginx/conf.d/00-tproxy-http.conf
for f in /etc/nginx/conf.d/00-tproxy-http.conf /etc/nginx/sites-available/tproxy-https.conf; do
  if [ -e "$f" ]; then cp -a "$f" "$f.bak.smart-edge.$TS"; fi
done
install -m 0644 /tmp/tproxy-https.conf /etc/nginx/sites-available/tproxy-https.conf
ln -sf /etc/nginx/sites-available/tproxy-https.conf /etc/nginx/sites-enabled/tproxy-https
