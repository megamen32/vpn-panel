#!/usr/bin/env bash
# Install only the shared decision executable/boundary; networking stays owned
# by the existing router controllers. Every replacement uses exact hash CAS.
set -euo pipefail
mode="${1:---check}"
artifact="${2:?usage: deploy-router-planner.sh --check|--apply ARTIFACT_DIR [EXPECTED_BINARY_SHA|absent EXPECTED_HELPER_SHA|absent EXPECTED_RECEIPT_SHA|absent]}"
expected_binary="${3:-absent}"
expected_helper="${4:-absent}"
expected_receipt="${5:-absent}"
[[ "$mode" == --check || "$mode" == --apply ]] || exit 2
for expected in "$expected_binary" "$expected_helper" "$expected_receipt"; do
  [[ "$expected" == absent || "$expected" =~ ^[0-9a-f]{64}$ ]] || exit 2
done
router="${BEZ_ROUTER_REMOTE:-root@10.77.0.10}"
[[ "$router" =~ ^[A-Za-z0-9_.@:-]+$ ]] || exit 2
manifest="$(python3 - "$artifact" <<'PY'
import hashlib,json,os,pathlib,re,stat,sys
def regular_bytes(path):
 fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
 with os.fdopen(fd,'rb') as source:
  assert stat.S_ISREG(os.fstat(source.fileno()).st_mode), 'nonregular source artifact'
  return source.read()
p=pathlib.Path(sys.argv[1]); receipt_bytes=regular_bytes(p/'build-receipt.json'); r=json.loads(receipt_bytes)
assert r['schema']=='bez.router-planner-build.v1' and r['target']=='mipsel-unknown-linux-musl'
assert re.fullmatch('[0-9a-f]{40}',r['source_revision'])
for name,key in [('bez-plan','binary_sha256'),('plan-adapter.sh','helper_sha256')]:
 assert hashlib.sha256(regular_bytes(p/name)).hexdigest()==r[key]
 assert re.fullmatch('[0-9a-f]{64}',r[key])
print(r['source_revision'],r['binary_sha256'],r['helper_sha256'],hashlib.sha256(receipt_bytes).hexdigest())
PY
)"
read -r revision binary_sha helper_sha receipt_sha <<<"$manifest"
sh -n "$artifact/plan-adapter.sh"
stage="/tmp/bez-plan-release-${revision:0:12}-$(date -u +%Y%m%dT%H%M%SZ)-$$"
ssh_opts=(-o BatchMode=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=5)
ssh "${ssh_opts[@]}" "$router" "umask 077; mkdir '$stage'"
trap 'ssh "${ssh_opts[@]}" "$router" "rm -rf '\''$stage'\''" >/dev/null 2>&1 || true' EXIT
scp -O "${ssh_opts[@]}" "$artifact/bez-plan" "$artifact/plan-adapter.sh" "$artifact/build-receipt.json" "$router:$stage/"
ssh "${ssh_opts[@]}" "$router" sh -s -- "$stage" "$mode" "$revision" "$binary_sha" "$helper_sha" "$receipt_sha" "$expected_binary" "$expected_helper" "$expected_receipt" <<'REMOTE'
set -eu
stage=$1 mode=$2 revision=$3 binary_sha=$4 helper_sha=$5 receipt_sha=$6 expected_binary=$7 expected_helper=$8 expected_receipt=$9
binary=/usr/bin/bez-plan
helper=/usr/lib/vpn-panel/plan-adapter.sh
receipt=/usr/lib/vpn-panel/planner-build-receipt.json
hash() {
  if [ -L "$1" ] || { [ -e "$1" ] && [ ! -f "$1" ]; }; then return 1; fi
  if [ -f "$1" ]; then sha256sum "$1" | cut -d' ' -f1; else printf 'absent\n'; fi
}
test "$(uname -m)" = mips
test -r /lib/libgcc_s.so.1
test -r /lib/ld-musl-mipsel-sf.so.1
test "$(hash "$stage/bez-plan")" = "$binary_sha"
test "$(hash "$stage/plan-adapter.sh")" = "$helper_sha"
test "$(hash "$stage/build-receipt.json")" = "$receipt_sha"
chmod 0755 "$stage/bez-plan"
sh -n "$stage/plan-adapter.sh"
. "$stage/plan-adapter.sh"
BEZ_PLAN_BIN="$stage/bez-plan"
# Exercise the exact durability boundary before installing any controller.
bez_plan_sync "$stage/plan-adapter.sh"
bez_plan_sync "$stage"
"$stage/bez-plan" engine-version --json >"$stage/engine.json"
test "$(jsonfilter -i "$stage/engine.json" -e '@.schema_version')" = 1
test "$(jsonfilter -i "$stage/engine.json" -e '@.engine')" = bez-autoheal
test "$(jsonfilter -i "$stage/engine.json" -e '@.source_revision')" = "$revision"
for family in regional local_repair dual_edge; do
  jsonfilter -i "$stage/engine.json" -e '@.families[*]' | grep -Fxq "$family"
done
if [ "$mode" = --check ]; then
  printf 'validated router planner revision=%s binary=%s helper=%s receipt=%s\n' "$revision" "$binary_sha" "$helper_sha" "$receipt_sha"
  exit 0
fi
# BusyBox flock has no -w option. Keep the same bounded wait on the
# already-open descriptor; never replace the lock inode or drop ownership.
lock_wait() {
  lock_wait_seconds=$1 lock_wait_fd=$2
  while ! flock -n "$lock_wait_fd"; do
    [ "$lock_wait_seconds" -gt 0 ] || return 1
    lock_wait_seconds=$((lock_wait_seconds - 1))
    sleep 1
  done
}
exec 8>/var/lock/vpn-panel-autoheal-engine.lock
lock_wait 15 8
current_binary=$(hash "$binary")
current_helper=$(hash "$helper")
current_receipt=$(hash "$receipt")
if [ "$current_binary" = "$binary_sha" ] && [ "$current_helper" = "$helper_sha" ] && [ "$current_receipt" = "$receipt_sha" ]; then
  printf 'already installed router planner revision=%s\n' "$revision"
  exit 0
fi
[ "$current_binary" = "$expected_binary" ] && [ "$current_helper" = "$expected_helper" ] && [ "$current_receipt" = "$expected_receipt" ] || {
  printf 'planner, adapter or receipt changed since review; refusing replacement\n' >&2; exit 1;
}
backup=/root/vpn-panel-autoheal/$(basename "$stage")
umask 077
mkdir -p "$backup" /usr/lib/vpn-panel
for name in binary helper receipt; do
  case "$name" in binary) path=$binary;; helper) path=$helper;; receipt) path=$receipt;; esac
  if [ -e "$path" ]; then [ -f "$path" ] && [ ! -L "$path" ]; cp -p "$path" "$backup/$name"; else : >"$backup/$name.absent"; fi
done
changed=0
rollback() {
  status=$?
  trap - EXIT HUP INT TERM
  if [ "$status" -ne 0 ] && [ "$changed" = 1 ]; then
    # Never overwrite a later installer or an unrelated manual edit.
    for name in binary helper receipt; do
      case "$name" in
        binary) path=$binary; installed=$binary_sha;;
        helper) path=$helper; installed=$helper_sha;;
        receipt) path=$receipt; installed=$receipt_sha;;
      esac
      if [ "$(hash "$path")" = "$installed" ]; then
        if [ -f "$backup/$name" ]; then
          cp -p "$backup/$name" "$path.rollback.$$" && mv -fT "$path.rollback.$$" "$path"
        else rm -f "$path"; fi
      fi
    done
    printf 'router planner installation failed; rollback evidence=%s\n' "$backup" >&2
  fi
  exit "$status"
}
trap rollback EXIT
trap 'exit 1' HUP INT TERM
changed=1
cp "$stage/plan-adapter.sh" "$helper.new.$$"
chmod 0644 "$helper.new.$$"
bez_plan_sync "$helper.new.$$"
mv -fT "$helper.new.$$" "$helper"
bez_plan_sync /usr/lib/vpn-panel
cp "$stage/bez-plan" "$binary.new.$$"
chmod 0755 "$binary.new.$$"
bez_plan_sync "$binary.new.$$"
mv -fT "$binary.new.$$" "$binary"
bez_plan_sync /usr/bin
cp "$stage/build-receipt.json" "$receipt.new.$$"
chmod 0644 "$receipt.new.$$"
bez_plan_sync "$receipt.new.$$"
mv -fT "$receipt.new.$$" "$receipt"
bez_plan_sync /usr/lib/vpn-panel
test "$(hash "$binary")" = "$binary_sha"
test "$(hash "$helper")" = "$helper_sha"
test "$(hash "$receipt")" = "$receipt_sha"
"$binary" engine-version --json >"$stage/installed.json"
test "$(jsonfilter -i "$stage/installed.json" -e '@.source_revision')" = "$revision"
for path in "$binary" "$helper" "$receipt"; do
  grep -Fxq "$path" /etc/sysupgrade.conf 2>/dev/null || printf '%s\n' "$path" >>/etc/sysupgrade.conf
done
bez_plan_sync /etc/sysupgrade.conf
trap - EXIT HUP INT TERM
printf 'installed router planner revision=%s receipt=%s backup=%s\n' "$revision" "$receipt_sha" "$backup"
REMOTE
