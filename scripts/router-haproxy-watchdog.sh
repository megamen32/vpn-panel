#!/bin/sh
set -u

ROUTER_TARGET="${ROUTER_TARGET:-root@10.77.0.10}"
ROUTER_IP="${ROUTER_IP:-10.77.0.10}"
CANARY_HOST="${CANARY_HOST:-chatgpt.com}"
STATE_FILE="${STATE_FILE:-/var/lib/router-haproxy-watchdog/state}"
SSH_BIN="${SSH_BIN:-ssh}"
CURL_BIN="${CURL_BIN:-curl}"
NOTIFY_BIN="${NOTIFY_BIN:-notify-producer}"
SSH_OPTS="${SSH_OPTS:--o BatchMode=yes -o ConnectTimeout=5}"
PROJECT="${NOTICEPLACE_PROJECT:-health-monitor}"
RECIPIENT="${NOTICEPLACE_RECIPIENT:-health}"
DEDUP_KEY="router-haproxy:lan-smart-edge"

log() {
  logger -t router-haproxy-watchdog -- "$*" 2>/dev/null || printf '%s\n' "$*" >&2
}

read_state() {
  [ -r "$STATE_FILE" ] && head -n 1 "$STATE_FILE" || printf '%s\n' healthy
}

write_state() {
  state_dir=${STATE_FILE%/*}
  [ "$state_dir" = "$STATE_FILE" ] || mkdir -p "$state_dir"
  state_tmp="$STATE_FILE.tmp.$$"
  printf '%s\n' "$1" > "$state_tmp"
  mv "$state_tmp" "$STATE_FILE"
}

service_ok() {
  # shellcheck disable=SC2086
  "$SSH_BIN" $SSH_OPTS "$ROUTER_TARGET" '/etc/init.d/haproxy status >/dev/null 2>&1'
}

route_ok() {
  "$CURL_BIN" --noproxy '*' --silent --show-error --output /dev/null \
    --connect-timeout 5 --max-time 10 \
    --resolve "$CANARY_HOST:443:$ROUTER_IP" "https://$CANARY_HOST/"
}

healthy() {
  service_ok && route_ok
}

repair() {
  log "router HAProxy is unhealthy; validating and restarting it"
  # Enable repairs deployment drift as well as a killed process.
  # shellcheck disable=SC2086
  "$SSH_BIN" $SSH_OPTS "$ROUTER_TARGET" \
    '/etc/init.d/haproxy enable && haproxy -c -f /etc/haproxy.cfg && /etc/init.d/haproxy restart'
}

notify_common() {
  [ -n "${NOTICEPLACE_URL:-}" ] || return 1
  [ -n "${NOTICEPLACE_HEALTH_TOKEN:-}" ] || return 1
  NOTIFY_CENTER_EVENT_URL="${NOTICEPLACE_URL%/}/v1/events"
  NOTIFY_CENTER_TOKEN="$NOTICEPLACE_HEALTH_TOKEN"
  export NOTIFY_CENTER_EVENT_URL NOTIFY_CENTER_TOKEN
  "$NOTIFY_BIN" "$@"
}

notify_down() {
  outage_id=$1
  notify_common \
    --project "$PROJECT" --recipient "$RECIPIENT" \
    --severity critical \
    --title "Маршрут Smart Edge на роутере недоступен" \
    --body "Проверка HAProxy или внешнего маршрута на $ROUTER_IP:443 не прошла. Сторож проверяет сервис; при его остановке попытается восстановить. Действие оператора пока не требуется." \
    --dedupe-key "$DEDUP_KEY" \
    --idempotency-key "router-haproxy-down:$outage_id"
}

notify_recovery() {
  outage_id=$1
  notify_common \
    --project "$PROJECT" --recipient "$RECIPIENT" \
    --dedupe-key "$DEDUP_KEY" \
    --idempotency-key "router-haproxy-recovery:$outage_id" \
    --resolve
}

finish_notifications() {
  state=$1
  outage_id=$2
  case "$state" in
    failed:*:pending)
      if notify_down "$outage_id"; then
        write_state "failed:$outage_id:sent"
      else
        log "NoticePlace outage delivery failed; the same idempotency key will be retried"
        return 1
      fi
      ;;
  esac
  write_state "recovered:$outage_id:pending"
  if notify_recovery "$outage_id"; then
    write_state healthy
    log "router HAProxy recovered; NoticePlace incident resolved"
    return 0
  fi
  log "NoticePlace recovery delivery failed; the same idempotency key will be retried"
  return 1
}

run_once() {
  state=$(read_state)
  case "$state" in
    failed:*:*|recovered:*:*) outage_id=$(printf '%s' "$state" | cut -d: -f2) ;;
    *) outage_id= ;;
  esac

  if healthy; then
    if [ -n "$outage_id" ]; then
      finish_notifications "$state" "$outage_id"
    else
      write_state healthy
    fi
    return
  fi

  if [ -z "$outage_id" ]; then
    outage_id="${NOW:-$(date -u +%Y%m%dT%H%M%SZ)}"
    state="failed:$outage_id:pending"
    write_state "$state"
  fi

  if [ "$state" = "failed:$outage_id:pending" ]; then
    if notify_down "$outage_id"; then
      state="failed:$outage_id:sent"
      write_state "$state"
    else
      log "NoticePlace outage delivery failed; continuing with HAProxy repair"
    fi
  fi

  # A failed external TLS route can be an upstream or DNS outage. Restarting
  # a healthy local proxy cannot repair that and disrupts all router traffic.
  if service_ok; then
    log "router HAProxy is running but the external route failed; leaving the service untouched"
    return 1
  fi

  if ! repair || ! healthy; then
    log "router HAProxy repair failed"
    return 1
  fi

  finish_notifications "$state" "$outage_id"
}

case "${1:---once}" in
  --once) run_once ;;
  --check) sh -n "$0" ;;
  *) echo "usage: $0 [--once|--check]" >&2; exit 2 ;;
esac
