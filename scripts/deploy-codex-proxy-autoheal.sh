#!/usr/bin/env bash
set -Eeuo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo_dir="$(cd "$script_dir/.." && pwd)"
remote_host="${CODEX_PROXY_AUTOHEAL_REMOTE:-server-44}"
systemd_dir="${CODEX_PROXY_AUTOHEAL_SYSTEMD_DIR:-/etc/systemd/system}"
remote_lib_dir="${CODEX_PROXY_AUTOHEAL_LIB_DIR:-/usr/local/lib/vpn-panel}"
receipt_root="${CODEX_PROXY_AUTOHEAL_RECEIPT_ROOT:-/var/lib/vpn-panel/deploy-receipts/codex-proxy-autoheal}"
stage_root="${CODEX_PROXY_AUTOHEAL_STAGE_ROOT:-/var/lib/vpn-panel/.tmp/codex-proxy-autoheal}"
receipt_id="${CODEX_PROXY_AUTOHEAL_RECEIPT_ID:-$(date -u +%Y%m%dT%H%M%SZ)-$BASHPID}"
artifact_dir="$repo_dir/deploy/server-44/codex-proxy-autoheal"
remote_script="$remote_lib_dir/codex-proxy-autoheal.sh"
service=codex-proxy-autoheal.service
timer=codex-proxy-autoheal.timer
target_service="${CODEX_PROXY_AUTOHEAL_TARGET_SERVICE:-sing-box}"
action="${1:-preview}"
planner_artifact="${BEZ_PLAN_DEPLOY_BIN:-}"
planner_revision="${BEZ_PLAN_DEPLOY_REVISION:-}"
planner_bin="${BEZ_PLAN_INSTALL_PATH:-/usr/bin/bez-plan}"
planner_helper="${BEZ_PLAN_HELPER_INSTALL_PATH:-/usr/lib/vpn-panel/plan-adapter.sh}"
planner_lock="${BEZ_PLAN_INSTALL_LOCK:-/run/lock/vpn-panel-autoheal-engine.lock}"
helper_source="$repo_dir/deploy/shared/bez-plan-adapter.sh"

for remote_path in "$systemd_dir" "$remote_lib_dir" "$receipt_root" "$stage_root" "$planner_bin" "$planner_helper" "$planner_lock"; do
  [[ "$remote_path" =~ ^/[A-Za-z0-9._/-]+$ && "$remote_path" != */../* && "$remote_path" != */.. ]] || {
    printf 'Deployment paths must be plain absolute paths without parent traversal\n' >&2
    exit 2
  }
done

[[ "$receipt_id" =~ ^[A-Za-z0-9._-]+$ ]] || {
  printf 'CODEX_PROXY_AUTOHEAL_RECEIPT_ID has unsupported characters\n' >&2
  exit 2
}
[[ "$target_service" =~ ^[A-Za-z0-9@_.:-]+$ ]] || {
  printf 'CODEX_PROXY_AUTOHEAL_TARGET_SERVICE has unsupported characters\n' >&2
  exit 2
}

verify() {
  local verify_dir
  bash -n "$artifact_dir/codex-proxy-autoheal.sh"
  sh -n "$helper_source"
  mkdir -p "$repo_dir/.tmp"
  verify_dir="$(mktemp -d "$repo_dir/.tmp/codex-proxy-autoheal-verify.XXXXXX")"
  sed 's|^ExecStart=.*|ExecStart=/bin/true|' "$artifact_dir/$service" \
    > "$verify_dir/$service"
  install -m 0644 "$artifact_dir/$timer" "$verify_dir/$timer"
  if ! systemd-analyze verify \
    "$verify_dir/$service" \
    "$verify_dir/$timer"; then
    rm -rf "$verify_dir"
    return 1
  fi
  rm -rf "$verify_dir"
}

apply() {
  [[ "${CODEX_PROXY_AUTOHEAL_LIVE_APPROVED:-}" == 1 ]] || {
    printf 'Set CODEX_PROXY_AUTOHEAL_LIVE_APPROVED=1 for live apply\n' >&2
    exit 2
  }
  verify
  [[ -n "$planner_artifact" && -f "$planner_artifact" ]] || {
    printf 'BEZ_PLAN_DEPLOY_BIN must name the built native shared planner\n' >&2
    exit 2
  }
  if [[ -z "$planner_revision" ]]; then
    planner_revision="$(git -C "$repo_dir" rev-parse --verify HEAD)" || exit 2
  fi
  [[ "$planner_revision" =~ ^[0-9a-f]{40}$ ]] || {
    printf 'BEZ_PLAN_DEPLOY_REVISION must identify the exact source commit\n' >&2
    exit 2
  }
  local planner_sha helper_sha expected_planner expected_helper observed
  planner_sha="$(python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$planner_artifact")"
  helper_sha="$(python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$helper_source")"
  # Freeze the installed artifacts before staging, then compare again under
  # the shared engine deployment lock. A concurrent newer install wins.
  observed="$(ssh -o BatchMode=yes "$remote_host" "sudo bash -s -- '$planner_bin' '$planner_helper'" <<'READ'
set -Eeuo pipefail
for path in "$@"; do
  if [[ -L "$path" || ( -e "$path" && ! -f "$path" ) ]]; then exit 2; fi
  if [[ -f "$path" ]]; then sha256sum "$path" | awk '{print $1}'; else printf 'missing\n'; fi
done
READ
)"
  expected_planner="${observed%%$'\n'*}"
  expected_helper="${observed#*$'\n'}"
  for observed in "$expected_planner" "$expected_helper"; do
    [[ "$observed" == missing || "$observed" =~ ^[0-9a-f]{64}$ ]] || exit 2
  done

  local receipt="$receipt_root/$receipt_id"
  local stage="$stage_root/$receipt_id"
  ssh -o BatchMode=yes "$remote_host" \
    "sudo bash -s -- '$stage_root' '$stage'" <<'STAGE'
set -Eeuo pipefail
install -d -m 0700 -o vpnuser -g vpnuser "$1"
mkdir -m 0700 "$2"
chown vpnuser:vpnuser "$2"
STAGE
  scp -q -o BatchMode=yes \
    "$artifact_dir/codex-proxy-autoheal.sh" \
    "$artifact_dir/$service" \
    "$artifact_dir/$timer" \
    "$helper_source" \
    "$remote_host:$stage/"
  scp -q -o BatchMode=yes "$planner_artifact" "$remote_host:$stage/bez-plan"

  ssh -o BatchMode=yes "$remote_host" \
    "sudo bash -s -- '$stage' '$receipt' '$systemd_dir' '$remote_lib_dir' '$target_service' '$planner_bin' '$planner_helper' '$planner_lock' '$planner_revision' '$planner_sha' '$helper_sha' '$expected_planner' '$expected_helper'" <<'REMOTE'
set -Eeuo pipefail
stage="$1"
receipt="$2"
systemd_dir="$3"
remote_lib_dir="$4"
target_service="$5"
planner_bin="$6"
planner_helper="$7"
planner_lock="$8"
planner_revision="$9"
planner_sha="${10}"
helper_sha="${11}"
expected_planner="${12}"
expected_helper="${13}"
service=codex-proxy-autoheal.service
timer=codex-proxy-autoheal.timer
remote_script="$remote_lib_dir/codex-proxy-autoheal.sh"
rendered_service="$stage/codex-proxy-autoheal-rendered.service"

artifact_hash() {
  [[ ! -L "$1" && ( ! -e "$1" || -f "$1" ) ]] || return 1
  if [[ -f "$1" ]]; then sha256sum "$1" | awk '{print $1}'; else printf 'missing\n'; fi
}

install -d -m 0755 "$(dirname "$planner_lock")"
exec 8>"$planner_lock"
flock -n 8 || { printf 'Shared planner installation is owned by another operation\n' >&2; exit 1; }
[[ ! -e "$receipt" && ! -L "$receipt" ]] || { printf 'Deployment receipt already exists; reconcile it before replay\n' >&2; exit 1; }
[[ "$(artifact_hash "$planner_bin")" == "$expected_planner" && "$(artifact_hash "$planner_helper")" == "$expected_helper" ]] || {
  printf 'Shared planner changed during staging; preserving installed artifacts\n' >&2
  exit 1
}
[[ "$(artifact_hash "$stage/bez-plan")" == "$planner_sha" && "$(artifact_hash "$stage/bez-plan-adapter.sh")" == "$helper_sha" ]] || exit 1
chmod 0755 "$stage/bez-plan"
timeout 5 "$stage/bez-plan" engine-version --json >"$stage/engine-version.json"
python3 - "$stage/engine-version.json" "$planner_revision" <<'PY'
import json,sys
with open(sys.argv[1]) as source: metadata=json.load(source)
if metadata.get('schema_version') != 1 or metadata.get('engine') != 'bez-autoheal' or metadata.get('source_revision') != sys.argv[2] or 'local_repair' not in metadata.get('families',[]):
    raise SystemExit('native shared planner source admission failed')
PY
printf '%s\n' '{"family":"local_repair","schema_version":1,"now_ms":1000,"context":"deployment-admission","target":"codex_proxy","desired_enabled":true,"prerequisite":{"ok":true,"checked_at_ms":1000},"local":{"ok":true,"checked_at_ms":1000},"upstream":null,"state":null}' \
  | timeout 5 "$stage/bez-plan" infrastructure-plan --json >"$stage/admission.json"
python3 - "$stage/admission.json" <<'PY'
import json,sys
with open(sys.argv[1]) as source: plan=json.load(source)
if (plan.get('family'),plan.get('schema_version'),plan.get('target'),plan.get('action')) != ('local_repair',1,'codex_proxy','hold'):
    raise SystemExit('native shared planner target admission failed')
PY

capture_path() {
  local name="$1" path="$2"
  if [[ -e "$path" ]]; then
    cp -a "$path" "$receipt/files/$name"
  else
    : > "$receipt/files/$name.missing"
  fi
}

restore_path() {
  local name="$1" path="$2"
  if [[ -e "$receipt/files/$name" ]]; then
    install -D -m "$(stat -c '%a' "$receipt/files/$name")" \
      "$receipt/files/$name" "$path"
  else
    rm -f "$path"
  fi
}

restore_shared() {
  local name="$1" path="$2" current installed before
  current="$(artifact_hash "$path")" || return 1
  installed="$(cat "$receipt/$name.installed.sha256")"
  before="$(cat "$receipt/$name.before.sha256")"
  if [[ "$current" == "$before" ]]; then return 0; fi
  if [[ "$current" != "$installed" ]]; then
    printf 'Preserving newer shared artifact during rollback: %s\n' "$path" >&2
    return 1
  fi
  if [[ -f "$receipt/files/$name" ]]; then
    local temporary
    temporary="$(mktemp "$path.rollback.XXXXXX")"
    install -m "$(stat -c '%a' "$receipt/files/$name")" "$receipt/files/$name" "$temporary"
    mv -fT "$temporary" "$path"
  else
    rm -f "$path"
  fi
}

install_atomic() {
  local source="$1" path="$2" mode="$3" temporary
  install -d -m 0755 "$(dirname "$path")"
  temporary="$(mktemp "$path.install.XXXXXX")"
  install -m "$mode" "$source" "$temporary"
  mv -fT "$temporary" "$path"
}

capture_unit_state() {
  local unit="$1"
  systemctl is-enabled "$unit" > "$receipt/$unit.enabled.before" 2>/dev/null \
    || printf 'disabled\n' > "$receipt/$unit.enabled.before"
  systemctl is-active "$unit" > "$receipt/$unit.active.before" 2>/dev/null \
    || printf 'inactive\n' > "$receipt/$unit.active.before"
}

restore_unit_state() {
  local unit="$1" enabled active
  enabled="$(cat "$receipt/$unit.enabled.before")"
  active="$(cat "$receipt/$unit.active.before")"
  case "$enabled" in
    enabled|enabled-runtime|linked|linked-runtime|alias) systemctl enable "$unit" >/dev/null ;;
    *) systemctl disable "$unit" >/dev/null 2>&1 || true ;;
  esac
  [[ "$active" == active ]] && systemctl start "$unit" || systemctl stop "$unit" || true
}

rollback() {
  systemctl disable --now "$timer" >/dev/null 2>&1 || true
  systemctl stop "$service" >/dev/null 2>&1 || true
  restore_path service "$systemd_dir/$service"
  restore_path timer "$systemd_dir/$timer"
  restore_path script "$remote_script"
  restore_shared helper "$planner_helper" || true
  restore_shared planner "$planner_bin" || true
  systemctl daemon-reload
  restore_unit_state "$service"
  restore_unit_state "$timer"
}

install -d -m 0700 "$receipt" "$receipt/files"
capture_path service "$systemd_dir/$service"
capture_path timer "$systemd_dir/$timer"
capture_path script "$remote_script"
capture_path planner "$planner_bin"
capture_path helper "$planner_helper"
printf '%s\n' "$expected_planner" >"$receipt/planner.before.sha256"
printf '%s\n' "$expected_helper" >"$receipt/helper.before.sha256"
printf '%s\n' "$planner_sha" >"$receipt/planner.installed.sha256"
printf '%s\n' "$helper_sha" >"$receipt/helper.installed.sha256"
printf '%s\n' "$planner_bin" >"$receipt/planner.path"
printf '%s\n' "$planner_helper" >"$receipt/helper.path"
cp "$stage/engine-version.json" "$receipt/engine-version.json"
capture_unit_state "$service"
capture_unit_state "$timer"
trap 'status=$?; rollback; rm -rf "$stage"; exit "$status"' ERR

# Quiesce only this controller. The proxy process and its connections remain.
# This also makes the explicit start below a new, unambiguous invocation.
for unit in "$timer" "$service"; do
  systemctl stop "$unit" || [[ "$(systemctl show --property=LoadState --value "$unit")" == not-found ]]
done
install -d -m 0755 "$remote_lib_dir"
install_atomic "$stage/bez-plan" "$planner_bin" 0755
install_atomic "$stage/bez-plan-adapter.sh" "$planner_helper" 0644
[[ "$(artifact_hash "$planner_bin")" == "$planner_sha" && "$(artifact_hash "$planner_helper")" == "$helper_sha" ]]
timeout 5 "$planner_bin" engine-version --json >"$receipt/engine-version-installed.json"
cmp "$receipt/engine-version.json" "$receipt/engine-version-installed.json"
install -m 0755 "$stage/codex-proxy-autoheal.sh" "$remote_script"
sed -E "s|^Environment=CODEX_PROXY_AUTOHEAL_SERVICE=.*$|Environment=CODEX_PROXY_AUTOHEAL_SERVICE=$target_service\nEnvironment=BEZ_PLAN_BIN=$planner_bin\nEnvironment=BEZ_PLAN_ADAPTER=$planner_helper\nEnvironment=CODEX_PROXY_AUTOHEAL_STATUS_FILE=$receipt/controller-status.json|" \
  "$stage/$service" > "$rendered_service"
systemd-analyze verify "$rendered_service" "$stage/$timer"
install -m 0644 "$rendered_service" "$systemd_dir/$service"
install -m 0644 "$stage/$timer" "$systemd_dir/$timer"
rm -rf "$stage"
systemctl daemon-reload
previous_invocation="$(systemctl show --property=InvocationID --value "$service")"
target_pid_before="$(systemctl show --property=MainPID --value "$target_service")"
start_ms="$(date +%s%3N)"
service_rc=0
if systemctl start "$service"; then service_rc=0; else service_rc=$?; fi
printf '%s\n' "$service_rc" >"$receipt/controller-start.exit"
systemctl show --property=InvocationID --property=ExecMainCode --property=ExecMainStatus \
  --property=Result --property=ActiveState --property=SubState "$service" >"$receipt/controller-unit.properties"
target_pid_after="$(systemctl show --property=MainPID --value "$target_service")"
systemctl is-active --quiet "$target_service"
[[ "$(artifact_hash "$planner_bin")" == "$planner_sha" && "$(artifact_hash "$planner_helper")" == "$helper_sha" ]]
python3 - "$receipt" "$planner_revision" "$target_service" "$start_ms" "$service_rc" \
  "$previous_invocation" "$target_pid_before" "$target_pid_after" <<'PY'
import hashlib,json,os,re,selectors,signal,stat,subprocess,sys,time
receipt,source,service,started,raw_rc,previous,before,after=sys.argv[1:]
def fail(message): raise SystemExit('controller acceptance failed: '+message)
path=os.path.join(receipt,'controller-status.json')
fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
try:
    info=os.fstat(fd)
    if not stat.S_ISREG(info.st_mode) or info.st_nlink!=1 or info.st_uid!=os.geteuid() or stat.S_IMODE(info.st_mode)&0o077:
        fail('unsafe observation file')
    with os.fdopen(fd,'rb',closefd=False) as stream: raw=stream.read(65537)
finally: os.close(fd)
if len(raw)>65536: fail('oversized observation')
data=json.loads(raw)
properties={}
with open(os.path.join(receipt,'controller-unit.properties')) as stream:
    for line in stream:
        key,separator,value=line.rstrip('\n').partition('=')
        if not separator or key in properties: fail('malformed systemd readback')
        properties[key]=value
invocation=data.get('invocation_id','')
loaded_invocation=properties.get('InvocationID','')
if not isinstance(invocation,str) or not re.fullmatch('[0-9a-f]{32}',invocation) or invocation==previous or (loaded_invocation and loaded_invocation!=invocation):
    fail('observation is not from this invocation')
if (data.get('schema_version'),data.get('controller'),data.get('source_revision'),data.get('service')) != (1,'codex_proxy_autoheal',source,service):
    fail('observation source or controller mismatch')
observation_sha=hashlib.sha256(raw).hexdigest()
marker='codex_proxy_observation_sha256='+observation_sha
with open('/proc/sys/kernel/random/boot_id') as stream: boot=stream.read().strip().replace('-','')
def journal_output():
    args=['journalctl','--boot=0','--no-pager','--output=json','--lines=4',
          '--output-fields=MESSAGE,_SYSTEMD_UNIT,_SYSTEMD_INVOCATION_ID,_BOOT_ID,__REALTIME_TIMESTAMP',
          '--grep=^'+marker+'$','_SYSTEMD_UNIT=codex-proxy-autoheal.service','_SYSTEMD_INVOCATION_ID='+invocation]
    child=subprocess.Popen(args,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,start_new_session=True)
    output=bytearray();deadline=time.monotonic()+2;selector=selectors.DefaultSelector()
    try:
        os.set_blocking(child.stdout.fileno(),False);selector.register(child.stdout,selectors.EVENT_READ)
        while time.monotonic()<deadline:
            if not selector.select(max(0,deadline-time.monotonic())): return None
            chunk=os.read(child.stdout.fileno(),min(4096,16385-len(output)))
            if not chunk:
                return bytes(output) if child.wait(timeout=max(0.01,deadline-time.monotonic()))==0 else None
            output.extend(chunk)
            if len(output)>16384: fail('journal output exceeds bound')
        return None
    finally:
        selector.close();child.stdout.close()
        if child.poll() is None:
            os.killpg(child.pid,signal.SIGKILL);child.wait(timeout=1)
journal=None
for attempt in range(3):
    output=journal_output()
    if output:
        for line in output.splitlines():
            entry=json.loads(line)
            if (entry.get('_SYSTEMD_UNIT'),entry.get('_SYSTEMD_INVOCATION_ID'),entry.get('_BOOT_ID'),entry.get('MESSAGE')) == ('codex-proxy-autoheal.service',invocation,boot,marker):
                journal=entry;break
    if journal: break
    if attempt<2: time.sleep(0.1)
if journal is None: fail('fresh trusted journal observation is unavailable')
times=[data.get(key) for key in ('started_at_ms','observed_at_ms','completed_at_ms')]
now=time.time_ns()//1_000_000
if any(type(value) is not int for value in times) or not (int(started)<=times[0]<=times[1]<=times[2]<=now) or now-times[0]>120000 or now-times[2]>15000:
    fail('stale or invalid observation time')
journal_time=journal.get('__REALTIME_TIMESTAMP')
if not isinstance(journal_time,str) or not journal_time.isdigit() or not (times[2]*1000<=int(journal_time)<=(now+1)*1000):
    fail('journal observation has invalid time')
if not re.fullmatch('[1-9][0-9]*',after) or data.get('target_main_pid')!=int(after):
    fail('target process readback mismatch')
plan=data.get('plan')
if not isinstance(plan,dict) or (plan.get('schema_version'),plan.get('family'),plan.get('target')) != (1,'local_repair','codex_proxy'):
    fail('invalid shared-core plan')
rc=int(raw_rc)
if rc==0:
    if properties.get('ExecMainStatus')!='0' or properties.get('Result')!='success' or properties.get('ActiveState')!='inactive' or data.get('exit_code')!=0 or data.get('local_ok') is not True or data.get('upstream_ok') is not True:
        fail('successful invocation lacks verified healthy evidence')
    # A collected inactive oneshot loses both InvocationID and ExecMainCode.
    # Its actual completion is bound above by the trusted current-boot journal,
    # exact receipt digest and the successful synchronous start command.
    if properties.get('ExecMainCode')!=('1' if loaded_invocation else '0'):
        fail('unexpected successful controller exit metadata')
    expected={'healthy':('hold','local_healthy'),'repaired':('restart','confirmed_local_failure')}
    if expected.get(data.get('outcome'))!=(plan.get('action'),plan.get('reason')):
        fail('unexpected healthy completion')
    acceptance='healthy'
elif rc==1:
    if not loaded_invocation or properties.get('ExecMainCode')!='1' or properties.get('ExecMainStatus')!='1' or properties.get('Result')!='exit-code' or properties.get('ActiveState')!='failed' or data.get('exit_code')!=1:
        fail('nonzero outcome is not the measured degraded exit')
    if (data.get('outcome'),plan.get('action'),plan.get('reason'))!=('degraded','hold','upstream_unavailable_local_healthy') or data.get('local_ok') is not True or data.get('upstream_ok') is not False:
        fail('failure is not an upstream-only shared-core hold')
    if before!=after: fail('upstream-only hold changed the target process')
    acceptance='degraded_upstream_only'
else: fail('unexpected service start exit')
result={'schema_version':1,'acceptance':acceptance,'source_revision':source,'service_start_exit':rc,
        'controller_exit':data['exit_code'],'invocation_id':invocation,'target_main_pid':int(after),
        'accepted_at_ms':now,'observation_sha256':observation_sha,'observation':data}
with open(os.path.join(receipt,'controller-journal.json'),'x') as stream:
    json.dump(journal,stream,sort_keys=True);stream.write('\n');stream.flush();os.fsync(stream.fileno())
with open(os.path.join(receipt,'acceptance.json'),'x') as stream:
    json.dump(result,stream,sort_keys=True);stream.write('\n');stream.flush();os.fsync(stream.fileno())
parent=os.open(receipt,os.O_RDONLY|os.O_DIRECTORY)
try: os.fsync(parent)
finally: os.close(parent)
print('Codex controller acceptance: '+acceptance+' (service exit '+str(rc)+')')
PY
systemctl enable --now "$timer"
systemctl is-active --quiet "$timer"
trap - ERR
REMOTE
  printf 'Codex proxy autoheal installed; rollback receipt: %s\n' "$receipt"
  printf "Rollback: CODEX_PROXY_AUTOHEAL_REMOTE=%q %q rollback %q\n" \
    "$remote_host" "$0" "$receipt"
}

rollback() {
  local receipt="${2:?rollback requires receipt path}"
  [[ "$receipt" == "$receipt_root/"* ]] || {
    printf 'rollback receipt must be under %s\n' "$receipt_root" >&2
    exit 2
  }
  ssh -o BatchMode=yes "$remote_host" \
    "sudo bash -s -- '$receipt' '$systemd_dir' '$remote_lib_dir' '$planner_lock'" <<'REMOTE'
set -Eeuo pipefail
receipt="$1"
systemd_dir="$2"
remote_lib_dir="$3"
planner_lock="$4"
service=codex-proxy-autoheal.service
timer=codex-proxy-autoheal.timer
remote_script="$remote_lib_dir/codex-proxy-autoheal.sh"
install -d -m 0755 "$(dirname "$planner_lock")"
exec 8>"$planner_lock"
flock -n 8 || { printf 'Shared planner installation is busy\n' >&2; exit 1; }

restore_path() {
  local name="$1" path="$2"
  if [[ -e "$receipt/files/$name" ]]; then
    install -D -m "$(stat -c '%a' "$receipt/files/$name")" \
      "$receipt/files/$name" "$path"
  else
    rm -f "$path"
  fi
}

restore_unit_state() {
  local unit="$1" enabled active
  enabled="$(cat "$receipt/$unit.enabled.before")"
  active="$(cat "$receipt/$unit.active.before")"
  case "$enabled" in
    enabled|enabled-runtime|linked|linked-runtime|alias) systemctl enable "$unit" >/dev/null ;;
    *) systemctl disable "$unit" >/dev/null 2>&1 || true ;;
  esac
  [[ "$active" == active ]] && systemctl start "$unit" || systemctl stop "$unit" || true
}

restore_shared() {
  local name="$1" path current installed before temporary
  # Older receipts predate shared-engine installation and own neither artifact.
  [[ -f "$receipt/$name.path" ]] || return 0
  path="$(cat "$receipt/$name.path")"
  [[ "$path" =~ ^/[A-Za-z0-9._/-]+$ && "$path" != */../* && "$path" != */.. && ! -L "$path" && ( ! -e "$path" || -f "$path" ) ]] || return 1
  current=missing
  [[ ! -f "$path" ]] || current="$(sha256sum "$path" | awk '{print $1}')"
  installed="$(cat "$receipt/$name.installed.sha256")"
  before="$(cat "$receipt/$name.before.sha256")"
  [[ "$current" != "$before" ]] || return 0
  if [[ "$current" != "$installed" ]]; then
    printf 'Preserving newer shared artifact during rollback: %s\n' "$path" >&2
    return 1
  fi
  if [[ -f "$receipt/files/$name" ]]; then
    temporary="$(mktemp "$path.rollback.XXXXXX")"
    install -m "$(stat -c '%a' "$receipt/files/$name")" "$receipt/files/$name" "$temporary"
    mv -fT "$temporary" "$path"
  else rm -f "$path"; fi
}

[[ -d "$receipt/files" ]] || {
  printf 'rollback receipt is incomplete: %s\n' "$receipt" >&2
  exit 2
}
systemctl disable --now "$timer" >/dev/null 2>&1 || true
systemctl stop "$service" >/dev/null 2>&1 || true
restore_path service "$systemd_dir/$service"
restore_path timer "$systemd_dir/$timer"
restore_path script "$remote_script"
restore_shared helper || true
restore_shared planner || true
systemctl daemon-reload
restore_unit_state "$service"
restore_unit_state "$timer"
printf 'Rolled back Codex proxy autoheal from %s\n' "$receipt"
REMOTE
}

case "$action" in
  preview)
    verify
    printf 'Codex proxy autoheal: probe api.openai.com through %s every five minutes; repair service %s\n' \
      "$remote_host" "$target_service"
    ;;
  apply) apply ;;
  rollback) rollback "$@" ;;
  *)
    printf 'Usage: %s [preview|apply|rollback RECEIPT]\n' "$0" >&2
    exit 2
    ;;
esac
