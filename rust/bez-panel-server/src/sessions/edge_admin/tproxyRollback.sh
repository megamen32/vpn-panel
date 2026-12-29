for f in /etc/nginx/conf.d/00-tproxy-http.conf /etc/nginx/sites-available/tproxy-https.conf; do
  if [ -e "$f.bak.smart-edge.$TS" ]; then cp -a "$f.bak.smart-edge.$TS" "$f"; fi
done
rm -f /etc/nginx/sites-enabled/tproxy-https
