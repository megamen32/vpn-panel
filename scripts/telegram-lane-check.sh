#!/usr/bin/env bash
# Telegram DC transparent-lane health check (server-100 LAN client view).
# Probes Telegram DC IPs through the lane and the HAOS TPROXY edge directly;
# alerts NoticePlace on a lane-down transition and resolves on recovery.
# Intended to run every 2 minutes from telegram-lane-check.timer.
set -uo pipefail

NOTIFY="${LANE_NOTIFY:-/opt/noticeplace/bin/notify-producer}"
PROJECT="${LANE_PROJECT:-telegram-lane.server-100}"
RECIPIENT="${LANE_RECIPIENT:-me}"
DEDUPE_KEY="telegram-lane-down"
STATE_FILE="${LANE_STATE_FILE:-/var/tmp/telegram-lane-check.state}"
protocol_helper="${TELEGRAM_MTPROTO_HELPER:-$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/telegram-mtproto-probe.py}"
protocol_deadline="${TELEGRAM_MTPROTO_DEADLINE_SECONDS:-10}"
protocol_status="${LANE_PROTOCOL_STATUS_FILE:-$STATE_FILE.protocol.json}"
exec 9>"$STATE_FILE.lock" || { echo "telegram-lane: probe-error opening state lock" >&2; exit 2; }
lock_rc=0
flock -n -E 75 9 || lock_rc=$?
case "$lock_rc" in
  0) ;;
  75) echo "telegram-lane: another check is running; skip duplicate cycle"; exit 0 ;;
  *) echo "telegram-lane: probe-error acquiring state lock (exit=$lock_rc)" >&2; exit 2 ;;
esac


probe() { timeout 6 bash -c "exec 3<>/dev/tcp/$1/$2" 2>/dev/null; }

# Generated probe targets: scripts/render-telegram-lan-policy.py
probe_ips="149.154.167.51 91.108.56.130 194.221.250.50 95.161.64.100"
lane_ok() {
  local ip
  for ip in $probe_ips; do
    if ! probe "$ip" 443; then
      echo "telegram-lane: failed TCP canary $ip:443" >&2
      return 1
    fi
  done
}

edge_ok() { probe 10.77.0.12 12555; }

if lane_ok; then
  protocol_rc=0
  timeout 12 python3 "$protocol_helper" --deadline "$protocol_deadline" \
    --output "$protocol_status" || protocol_rc=$?
  case "$protocol_rc" in
    0) state=ok; reason="" ;;
    1) state=protocol-degraded; reason="TCP acceptance succeeded but native MTProto did not return a valid nonce-matched resPQ; no LAN restart is requested" ;;
    *) state=probe-error; reason="native MTProto monitor failed (exit=$protocol_rc); transport health is unknown" ;;
  esac
elif edge_ok; then
  state=down
  reason="TCP to Telegram DC IPs fails while HAOS Smart Edge :12555 is reachable; the failing path requires diagnosis"
else
  state=down
  reason="HAOS Smart Edge :12555 unreachable — TPROXY listener down, LAN Telegram steering leads to a dead edge"
fi

last="$(cat "$STATE_FILE" 2>/dev/null || echo ok)"
if [[ "$state" != "ok" && "$last" != "$state" ]]; then
  "$NOTIFY" --project "$PROJECT" --recipient "$RECIPIENT" --severity critical \
    --title "Telegram TPROXY lane $state" --body "$reason" \
    --dedupe-key "$DEDUPE_KEY" \
    --idempotency-key "$DEDUPE_KEY:$(date -u +%Y%m%dT%H%M%SZ)" >/dev/null 2>&1 || true
elif [[ "$state" == "ok" && "$last" != "ok" ]]; then
  "$NOTIFY" --project "$PROJECT" --dedupe-key "$DEDUPE_KEY" --resolve >/dev/null 2>&1 || true
fi
candidate="$(mktemp "$STATE_FILE.XXXXXX")" || exit 2
trap 'rm -f "$candidate"' EXIT
printf '%s\n' "$state" > "$candidate" && mv "$candidate" "$STATE_FILE" || exit 2
echo "telegram-lane: $state${reason:+ — $reason}"
case "$state" in ok) exit 0 ;; probe-error) exit 2 ;; *) exit 1 ;; esac
