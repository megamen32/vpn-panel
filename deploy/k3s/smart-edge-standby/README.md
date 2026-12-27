# Запасной Smart Edge (VPN) в k3s

С 25.12.2026 запас живёт в k3s, namespace `vpn`, адрес 192.168.2.254 (MetalLB, пул
`vpn-standby`). Две копии: server-88 и server-44. Основа прежняя: Home Assistant
10.77.0.12. Между ними выбирает роутер (`/usr/sbin/smart-edge-failover`).

- Порты: DNS 2053, TLS 2443, прокси 23125-23128 и 23130, с паролем 63125-63128 и 63130.
- Настройки: секрет `vpn/smart-edge-config` (config, singbox, proxy-users, options).
  Правила DNS копии сами берут у панели каждые 30 секунд, общий диск не нужен.
- Панель применяет правила через `scripts/smart-edge-standby-policy.sh` с узким доступом
  `/etc/vpn-panel/smart-edge-standby.kubeconfig` (только namespace vpn, поды и exec).
- Свежая копия получает адрес после первого ответа ChatGPT через неё, но не позже 90 секунд.

## Обновить

1. Собрать и проверить образ: `scripts/deploy-server44-smart-edge-standby.sh --check`. Отправить его в
   10.77.0.41:5000/vpn-smart-edge, поменять sha256 в vpn-standby.yaml, `kubectl apply`.
2. Не запускать этот скрипт с `--apply`: он поднимет старый контейнер на 44, а роутер на него не смотрит.
   `--check` берёт исходные файлы из работающего контейнера, поэтому сейчас ему нужен
   `SMART_EDGE_STANDBY_RECOVER_RELEASE` или временно запущенный старый контейнер.
3. Настройки: обновить секрет и `kubectl -n vpn rollout restart deploy/smart-edge-standby`.

## Откат на server-44

1. server-44: `sudo docker start vpn-smart-edge-standby`
2. Роутер: `/root/vpn-standby-k3s-20261225/rollback.sh`
3. server-100, вернуть на место сохранённые файлы:
   - `/etc/haproxy/haproxy.cfg.before-vpn-k3s-20261225`, затем `systemctl reload haproxy`
   - `/usr/local/lib/vpn-panel/scripts/deploy-haos-transparent-smart-edge.sh.before-vpn-k3s-20261225`
   - `~/k3s-db-migration/vpn-standby/gptadmin-proxy-route-vusa.service.old` в /etc/systemd/system, daemon-reload, restart
   - `~/k3s-db-migration/vpn-standby/router-health-lite.py.old` в ~/.local/bin
4. Когда старый запас отвечает: `kubectl -n vpn scale deploy/smart-edge-standby --replicas=0`.
