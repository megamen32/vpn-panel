#!/usr/bin/env bash
set -euo pipefail

panel_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
stamp="$(date -u +%Y%m%d_%H%M%S)"
script_target="/usr/local/sbin/router-haproxy-watchdog"
service_target="/etc/systemd/system/router-haproxy-watchdog.service"
timer_target="/etc/systemd/system/router-haproxy-watchdog.timer"

for target in "$script_target" "$service_target" "$timer_target"; do
  if sudo test -e "$target"; then
    sudo cp -a "$target" "$target.bak_$stamp"
  fi
done

sudo install -m 0755 -o root -g root \
  "$panel_dir/scripts/router-haproxy-watchdog.sh" "$script_target"
sudo install -m 0644 -o root -g root \
  "$panel_dir/deploy/server-100/systemd/router-haproxy-watchdog.service" "$service_target"
sudo install -m 0644 -o root -g root \
  "$panel_dir/deploy/server-100/systemd/router-haproxy-watchdog.timer" "$timer_target"

sudo "$script_target" --check
sudo systemd-analyze verify "$service_target" "$timer_target"
sudo systemctl daemon-reload
sudo systemctl enable --now router-haproxy-watchdog.timer
sudo systemctl start router-haproxy-watchdog.service
sudo systemctl is-active --quiet router-haproxy-watchdog.timer

echo "Router HAProxy watchdog is active every 30 seconds."
echo "Rollback assets use suffix: $stamp"
