#!/usr/bin/env bash
set -Eeuo pipefail

PROXY_URL="${CODEX_PROXY_AUTOHEAL_PROXY_URL:-http://127.0.0.1:3128}"
CANARY_URL="${CODEX_PROXY_AUTOHEAL_CANARY_URL:-https://api.openai.com/v1/models}"
STATE_DIR="${CODEX_PROXY_AUTOHEAL_STATE_DIR:-/var/lib/vpn-panel/codex-proxy-autoheal}"
STATE_FILE="${CODEX_PROXY_AUTOHEAL_STATE_FILE:-$STATE_DIR/state}"
LOCK_FILE="${CODEX_PROXY_AUTOHEAL_LOCK_FILE:-$STATE_DIR/lock}"
CURL="${CODEX_PROXY_AUTOHEAL_CURL:-curl}"
SYSTEMCTL="${CODEX_PROXY_AUTOHEAL_SYSTEMCTL:-systemctl}"
LOGGER="${CODEX_PROXY_AUTOHEAL_LOGGER:-logger}"
SLEEP="${CODEX_PROXY_AUTOHEAL_SLEEP:-sleep}"
PROBE_ATTEMPTS="${CODEX_PROXY_AUTOHEAL_PROBE_ATTEMPTS:-2}"
RETRY_DELAY_SECONDS="${CODEX_PROXY_AUTOHEAL_RETRY_DELAY_SECONDS:-3}"
REPAIR_COOLDOWN_SECONDS="${CODEX_PROXY_AUTOHEAL_REPAIR_COOLDOWN_SECONDS:-900}"
SERVICE="${CODEX_PROXY_AUTOHEAL_SERVICE:-sing-box}"
PLAN_STATE_FILE="${CODEX_PROXY_AUTOHEAL_PLAN_STATE_FILE:-$STATE_DIR/planner.json}"
PLAN_ADAPTER="${BEZ_PLAN_ADAPTER:-/usr/lib/vpn-panel/plan-adapter.sh}"
STATUS_FILE="${CODEX_PROXY_AUTOHEAL_STATUS_FILE:-$STATE_DIR/status.json}"

for numeric in "$PROBE_ATTEMPTS" "$RETRY_DELAY_SECONDS" "$REPAIR_COOLDOWN_SECONDS"; do
  [[ "$numeric" =~ ^[0-9]+$ ]] || {
    printf 'Codex proxy autoheal requires non-negative numeric settings\n' >&2
    exit 2
  }
done
(( PROBE_ATTEMPTS >= 1 && PROBE_ATTEMPTS <= 2 && RETRY_DELAY_SECONDS <= 3 && REPAIR_COOLDOWN_SECONDS <= 86400 )) || {
  printf 'Codex proxy probe budget must fit the two-minute service deadline\n' >&2
  exit 2
}
[[ "$SERVICE" =~ ^[A-Za-z0-9@_.:-]+$ ]] || {
  printf 'CODEX_PROXY_AUTOHEAL_SERVICE has unsupported characters\n' >&2
  exit 2
}

umask 077
mkdir -p "$STATE_DIR"
exec 9>"$LOCK_FILE"
flock -n 9 || exit 0
started_at_ms="$(date +%s%3N)"

read_last_repair() {
  local value=0
  if [[ -r "$STATE_FILE" ]]; then
    value="$(sed -n 's/^last_repair=//p' "$STATE_FILE" | head -1)"
  fi
  [[ "$value" =~ ^[0-9]+$ ]] || value=0
  printf '%s\n' "$value"
}

write_state() {
  local status="$1" last_repair="$2" temporary
  temporary="$STATE_FILE.tmp.$$"
  printf 'status=%s\nlast_repair=%s\nchecked_at=%s\n' \
    "$status" "$last_repair" "$(date --iso-8601=seconds)" > "$temporary"
  mv "$temporary" "$STATE_FILE"
}

# A factual receipt of this invocation, not another repair decision. The
# deployment operator admits a degraded hold only after checking this against
# systemd's completed invocation and the installed engine's exact source.
write_observation() {
  local outcome="$1" exit_code="$2" metadata target_pid
  metadata="$(bez_plan_bounded "$BEZ_PLAN_BIN" engine-version --json)" || return 1
  target_pid="$("$SYSTEMCTL" show --property=MainPID --value "$SERVICE")" || return 1
  python3 - "$STATUS_FILE" "$outcome" "$exit_code" "${INVOCATION_ID:-}" \
    "$started_at_ms" "$now_ms" "$SERVICE" "$target_pid" "$local_ok" "$upstream_ok" \
    "$metadata" "$BEZ_PLAN_RESPONSE" <<'PY'
import hashlib,json,os,stat,sys,time,uuid
path,outcome,exit_code,invocation,started,observed,service,pid,local,upstream,metadata,plan=sys.argv[1:]
metadata=json.loads(metadata);plan=json.loads(plan)
if (metadata.get('schema_version'),metadata.get('engine')) != (1,'bez-autoheal') or 'local_repair' not in metadata.get('families',[]):
    raise SystemExit('shared engine receipt metadata is invalid')
if (plan.get('schema_version'),plan.get('family'),plan.get('target')) != (1,'local_repair','codex_proxy') or not isinstance(plan.get('state'),dict):
    raise SystemExit('shared engine receipt plan is invalid')
data={'schema_version':1,'controller':'codex_proxy_autoheal','source_revision':metadata.get('source_revision'),
      'invocation_id':invocation,'started_at_ms':int(started),'observed_at_ms':int(observed),
      'completed_at_ms':time.time_ns()//1_000_000,'service':service,'target_main_pid':int(pid),
      'local_ok':json.loads(local),'upstream_ok':json.loads(upstream),'outcome':outcome,'exit_code':int(exit_code),
      'plan':{key:plan[key] for key in ('schema_version','family','target','action','reason')}}
payload=json.dumps(data,sort_keys=True)+'\n'
parent,name=os.path.split(path);fd=os.open(parent or '.',os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
temporary='.'+name+'.'+uuid.uuid4().hex
try:
    parent_stat=os.fstat(fd)
    if parent_stat.st_uid != os.geteuid() or stat.S_IMODE(parent_stat.st_mode)&0o077:
        raise SystemExit('controller receipt directory must be private and owned')
    try: current=os.stat(name,dir_fd=fd,follow_symlinks=False)
    except FileNotFoundError: current=None
    if current and (not stat.S_ISREG(current.st_mode) or current.st_nlink!=1 or current.st_uid!=os.geteuid()):
        raise SystemExit('controller receipt path is not a private regular file')
    output=os.open(temporary,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=fd)
    with os.fdopen(output,'w') as stream:
        stream.write(payload);stream.flush();os.fsync(stream.fileno())
    os.replace(temporary,name,src_dir_fd=fd,dst_dir_fd=fd);os.fsync(fd)
finally:
    try: os.unlink(temporary,dir_fd=fd)
    except FileNotFoundError: pass
    os.close(fd)
# systemd may collect a successful oneshot immediately. Journald retains the
# trusted unit/invocation fields for this exact durable observation's digest.
print('codex_proxy_observation_sha256='+hashlib.sha256(payload.encode()).hexdigest(),flush=True)
PY
}

probe_once() {
  local code rc
  set +e
  code="$(env -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY -u NO_PROXY \
    "$CURL" --noproxy '' --proxy "$PROXY_URL" \
      --silent --show-error --output /dev/null --write-out '%{http_code}' \
      --connect-timeout 10 --max-time 25 "$CANARY_URL")"
  rc=$?
  set -e
  case "$rc:$code" in
    0:200|0:401|0:403|0:404|0:405|0:429) return 0 ;;
    *) return 1 ;;
  esac
}

probe() {
  local attempt=1
  while (( attempt <= PROBE_ATTEMPTS )); do
    if probe_once; then
      return 0
    fi
    if (( attempt < PROBE_ATTEMPTS && RETRY_DELAY_SECONDS > 0 )); then
      "$SLEEP" "$RETRY_DELAY_SECONDS"
    fi
    ((attempt++))
  done
  return 1
}

local_observation() {
  local unit_state
  unit_state="$("$SYSTEMCTL" is-active "$SERVICE")" || true
  case "$unit_state" in
    inactive|failed) printf 'false\n'; return 0 ;;
    active) ;;
    *) printf 'null\n'; return 0 ;;
  esac

  # A refused loopback connection is evidence of a missing local listener.
  # Timeouts, remote proxy URLs, and inconclusive checks preserve live tunnels.
  python3 - "$PROXY_URL" <<'PY'
import ipaddress
import socket
import sys
from urllib.parse import urlsplit

try:
    proxy = urlsplit(sys.argv[1])
    host = proxy.hostname
    if not host or (host != "localhost" and not ipaddress.ip_address(host).is_loopback):
        print("null")
        sys.exit(0)
    port = proxy.port or {"http": 80, "https": 443}[proxy.scheme]
    with socket.create_connection((host, port), timeout=2):
        pass
    print("true")
except ConnectionRefusedError:
    print("false")
except (KeyError, OSError, ValueError):
    print("null")
PY
}

log() {
  "$LOGGER" -t vpn-panel-codex-proxy "$1" || true
}

last_repair="$(read_last_repair)"
[[ -r "$PLAN_ADAPTER" ]] || {
  write_state degraded "$last_repair"
  log "Shared planner adapter is unavailable; preserving $SERVICE"
  exit 1
}
. "$PLAN_ADAPTER"
plan_context="codex-proxy:$SERVICE"
if [[ -e "$PLAN_STATE_FILE" || -L "$PLAN_STATE_FILE" ]]; then
  opaque_state="$(bez_plan_state "$PLAN_STATE_FILE")" || exit 1
else
  # One-time migration preserves the existing live cooldown. Afterwards the
  # adapter transports opaque state and never interprets policy counters.
  opaque_state="$(python3 -c '
import json,sys
previous=int(sys.argv[2])
if not 0 <= previous <= (2**64-1)//1000: sys.exit(1)
print(json.dumps({"context":sys.argv[1],"target":"codex_proxy","local_failures":0,
 "last_local_checked_at_ms":None,"last_local_ok":None,
 "last_attempt_ms":previous*1000 if previous else None,"last_action_checked_at_ms":None}))
' "$plan_context" "$last_repair")" || exit 1
fi

upstream_ok=false
local_ok=null
if probe; then
  upstream_ok=true
  local_ok=true
else
  local_ok="$(local_observation)" || local_ok=null
fi
case "$local_ok" in true|false|null) ;; *) local_ok=null ;; esac
now_ms="$(date +%s%3N)"
cooldown_ms=$((REPAIR_COOLDOWN_SECONDS * 1000))
request="$(printf '{"family":"local_repair","schema_version":1,"now_ms":%s,"context":"%s","target":"codex_proxy","desired_enabled":true,"prerequisite":{"ok":true,"checked_at_ms":%s},"local":{"ok":%s,"checked_at_ms":%s},"upstream":{"ok":%s,"checked_at_ms":%s},"policy":{"cooldown_ms":%s},"state":%s}' \
  "$now_ms" "$plan_context" "$now_ms" "$local_ok" "$now_ms" "$upstream_ok" "$now_ms" "$cooldown_ms" "$opaque_state")"
if ! bez_plan_call local_repair "$request" "$PLAN_STATE_FILE"; then
  write_state degraded "$last_repair"
  log "Shared planner failed; preserving $SERVICE"
  exit 1
fi

# This is a compatibility receipt of the reserved attempt time, not a decision.
last_repair="$(printf '%s' "$BEZ_PLAN_RESPONSE" | python3 -c 'import json,sys; print((json.load(sys.stdin)["state"]["last_attempt_ms"] or 0)//1000)')"
case "$BEZ_PLAN_ACTION:$BEZ_PLAN_TARGET" in
  hold:codex_proxy)
    if [[ "$upstream_ok" == true ]]; then
      write_state healthy "$last_repair"
      write_observation healthy 0
      exit 0
    fi
    write_state degraded "$last_repair"
    log "OpenAI proxy canary degraded; preserving $SERVICE ($BEZ_PLAN_REASON)"
    write_observation degraded 1
    exit 1
    ;;
  restart:codex_proxy) ;;
  *) log "Unexpected planner intent; preserving $SERVICE"; exit 1 ;;
esac

log "OpenAI proxy canary failed and local service or listener is down; restarting $SERVICE"
# Rust reservation has already been atomically saved, even if restart fails or
# this process terminates during the post-check. Keep the legacy receipt aligned.
write_state degraded "$last_repair"
if ! "$SYSTEMCTL" restart "$SERVICE"; then
  write_state failed "$last_repair"
  log "$SERVICE restart command failed"
  exit 1
fi
"$SLEEP" 2
if "$SYSTEMCTL" is-active --quiet "$SERVICE" && probe; then
  write_state repaired "$last_repair"
  log "$SERVICE recovered; OpenAI proxy canary passed"
  local_ok=true
  upstream_ok=true
  write_observation repaired 0
  exit 0
fi

write_state failed "$last_repair"
log "$SERVICE restart did not restore the OpenAI proxy canary"
exit 1
