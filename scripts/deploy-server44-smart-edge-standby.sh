#!/usr/bin/env bash
set -euo pipefail
# REMOVE_AFTER(2027-03-27): the --apply half and the container on server-44. The k3s
# standby (deploy/k3s/smart-edge-standby) replaces them; move the image build there first.
# Build a reviewable, immutable release. Only --apply changes the target host.
mode="${1:---check}"
[[ "$mode" == --check || "$mode" == --apply ]] || { echo 'usage: deploy-server44-smart-edge-standby.sh --check|--apply' >&2; exit 2; }
# Explicit recovery rollout (use the same profile for --check and --apply):
# SMART_EDGE_STANDBY_UPSTREAM_PROFILE=independent ./scripts/deploy-server44-smart-edge-standby.sh --apply
# "independent" installs the archived release's Google 8.8.8.8 / Quad9 DoT 9.9.9.9
# profile. "preserve" keeps valid explicit target settings and is the default.
upstream_profile="${SMART_EDGE_STANDBY_UPSTREAM_PROFILE:-preserve}"
case "$upstream_profile" in preserve|independent) ;; *) echo 'invalid standby upstream profile: use preserve or independent' >&2; exit 2 ;; esac
root="$(cd "$(dirname "$0")/.." && pwd)"
source_repo="${SMART_EDGE_STANDBY_SOURCE_REPOSITORY:-$root}"
target="${SMART_EDGE_STANDBY_REMOTE:-vpnuser@10.77.0.40}"
haos="${SMART_EDGE_STANDBY_HAOS:-root@10.77.0.12}"
haos_container=app_00000000_bezrabotnyi_transparent_smart_edge
standby_container=vpn-smart-edge-standby
source_commit="$(git -C "$source_repo" rev-parse --verify "${SMART_EDGE_STANDBY_SOURCE_REF:-HEAD}^{commit}")"
source_tree="$(git -C "$source_repo" rev-parse "$source_commit:deploy/haos/transparent-smart-edge-addon")"
[[ "$source_commit" =~ ^[0-9a-f]{40}$ && "$source_tree" =~ ^[0-9a-f]{40}$ ]] || exit 2
stamp="$(date -u +%Y%m%dT%H%M%SZ)-$$-$RANDOM"
image="local/vpn-smart-edge-standby:${source_commit:0:12}-$stamp"
mkdir -p "$root/.tmp"
work="$(mktemp -d "$root/.tmp/standby-build.XXXXXXXX")"
chmod 700 "$work"
phase=source-archive
phase() { phase="$1"; printf 'STANDBY_PHASE %s\n' "$phase" >&2; }
cleanup() {
  rc=$?
  trap - EXIT
  if [[ "$rc" != 0 ]]; then printf 'STANDBY_FAILURE phase=%s exit=%s\n' "$phase" "$rc" >&2; fi
  rm -rf "$work"
  exit "$rc"
}
trap cleanup EXIT
mkdir -p "$work/bin" "$work/data" "$work/source"
git -C "$source_repo" archive "$source_commit" deploy/haos/transparent-smart-edge-addon deploy/server-44/smart-edge-standby scripts/stage-infrastructure-planner.py | tar -C "$work/source" -xf -
addon="$work/source/deploy/haos/transparent-smart-edge-addon"
standby="$work/source/deploy/server-44/smart-edge-standby"
source_version="$(python3 -c 'import sys; print(next(line.split(":",1)[1].strip().strip(chr(34)+chr(39)) for line in open(sys.argv[1]) if line.startswith("version:")))' "$addon/config.yaml")"
[[ -n "$source_version" && -s "$addon/rootfs/usr/bin/apply-smartdns-policy.py" && -s "$addon/rootfs/usr/bin/project-smartdns-config.py" && -s "$standby/check-runtime.py" ]] || { echo 'selected source commit lacks the supported policy/upstream/runtime helpers' >&2; exit 1; }
cp -a "$addon/rootfs" "$work/rootfs"
cp "$standby/Dockerfile" "$work/Dockerfile"
python3 "$work/source/scripts/stage-infrastructure-planner.py" \
  --source "$source_repo" --revision "$source_commit" --output "$work/shared-autoheal"
# Private per-target data and raw source are not Docker build inputs.
printf 'data/\nsource/\ncanonical-policy.json\n' > "$work/.dockerignore"
phase build-binaries
for binary in smartdns smart-edge route-probe codex-route-health; do
  case "$binary" in smartdns) module=smartdns; package=.;; smart-edge) module=smartedge; package=.;; route-probe) module=smartedge; package=./cmd/route-probe;; codex-route-health) module=smartedge; package=./cmd/codex-route-health;; esac
  (cd "$addon/$module" && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -buildvcs=false -trimpath -ldflags '-s -w' -o "$work/bin/$binary" "$package")
done

# Serialize private snapshots and deployments with the normal policy writer.
umask 077
phase snapshot-target
exec {apply_lock_fd}>"$root/.tmp/smart-dns-apply.lock"
flock -w 20 "$apply_lock_fd" || { echo 'another Smart Edge apply is running' >&2; exit 1; }
old_identity="$(ssh -o BatchMode=yes -o ConnectTimeout=10 "$target" "test \"\$(hostname)\" = server-44 && { sudo -n docker inspect '$standby_container' --format '{{.Id}} {{.Image}}' 2>/dev/null || true; }")"
old_id= old_image=
if [[ -n "$old_identity" ]]; then
  read -r old_id old_image <<<"$old_identity"
  [[ "$old_id" =~ ^[0-9a-f]{64}$ && "$old_image" =~ ^sha256:[0-9a-f]{64}$ ]] || exit 1
fi
if [[ -n "$old_image" ]]; then
  for file in config.json singbox.json proxy-users.json options.json; do
    ssh -o BatchMode=yes -o ConnectTimeout=10 "$target" "sudo -n docker exec '$old_id' cat '/data/$file'" > "$work/data/$file"
  done
  ssh -o BatchMode=yes -o ConnectTimeout=10 "$target" "sudo -n docker exec '$old_id' cat /usr/bin/sing-box" > "$work/bin/sing-box"
elif [[ -n "${SMART_EDGE_STANDBY_RECOVER_RELEASE:-}" ]]; then
  release="$SMART_EDGE_STANDBY_RECOVER_RELEASE"
  [[ "$release" =~ ^[0-9]{8}T[0-9]{6}Z-[0-9]+-[0-9]+$ ]] || exit 2
  for file in config.json singbox.json proxy-users.json options.json; do
    ssh -o BatchMode=yes -o ConnectTimeout=10 "$target" "sudo -n cat '/etc/vpn-panel/smart-edge-standby/incoming-$release/$file'" > "$work/data/$file"
  done
else
  for file in config.json singbox.json proxy-users.json options.json; do
    ssh -o BatchMode=yes -o ConnectTimeout=10 -p 2228 "$haos" "docker exec '$haos_container' cat '/data/$file'" > "$work/data/$file"
  done
fi
if [[ -z "$old_image" ]]; then
  curl -fsSL --max-time 90 https://github.com/SagerNet/sing-box/releases/download/v1.13.14/sing-box-1.13.14-linux-amd64.tar.gz |
    tar -xzO sing-box-1.13.14-linux-amd64/sing-box > "$work/bin/sing-box"
fi
chmod 600 "$work/data/"*.json
for file in "$work/data/"*.json; do jq -e 'type == "object"' "$file" >/dev/null; done
# This static 1.13.14 artifact is the audited current standby binary. Do not
# silently substitute the different CGO-enabled host binary with the same version.
singbox_sha256=68aeab83cc4ab2659a5b92232261a20746ccdafc3b3d1e19b2d63247eec3bbf7
[[ "$(sha256sum "$work/bin/sing-box" | cut -d' ' -f1)" = "$singbox_sha256" ]] || { echo 'sing-box artifact differs from the supported static binary' >&2; exit 1; }
chmod 755 "$work/bin/sing-box"
"$work/bin/sing-box" version | head -1 | grep -Fx 'sing-box version 1.13.14'

python3 - "$work/data" "$standby/options.json" "${old_image:-${SMART_EDGE_STANDBY_RECOVER_RELEASE:-}}" "$upstream_profile" <<'PY'
import ipaddress, json, pathlib, sys
data=pathlib.Path(sys.argv[1]); defaults=json.loads(pathlib.Path(sys.argv[2]).read_text())
existing=json.loads((data/'options.json').read_text()); base=json.loads((data/'config.json').read_text())
options={**defaults, **existing} if sys.argv[3] else {**existing, **defaults}
if sys.argv[3] and 'direct_dns_host' not in existing:
    direct=base.get('directDns', {})
    try: address=ipaddress.ip_address(direct.get('host', ''))
    except ValueError: address=None
    if address and address.is_global and not address.is_multicast and not address.is_reserved:
        options.update(direct_dns_host=direct['host'], direct_dns_port=direct.get('port',53), direct_dns_timeout_ms=direct.get('timeoutMs',2000))
if sys.argv[4] == 'independent':
    expected={'direct_dns_host':'8.8.8.8','direct_dns_port':53,'direct_dns_timeout_ms':2000,
              'fallback_dns_enabled':True,'fallback_dns_host':'9.9.9.9','fallback_dns_port':853,'fallback_dns_timeout_ms':3000}
    if any(defaults.get(key) != value for key, value in expected.items()):
        raise SystemExit('archived release lacks the requested independent upstream profile')
    options.update({key: value for key, value in defaults.items() if key.startswith(('direct_dns_', 'fallback_dns_'))})
# Standby service boundaries are deliberate, regardless of old wildcard options.
options.update(dns_listen_host='10.77.0.40', edge_listen_host='10.77.0.40', telegram_tproxy_enabled=False, public_dns_enabled=False)
(data/'options.json').write_text(json.dumps(options,indent=2)+'\n')
PY
phase prepare-policy
python3 "$addon/rootfs/usr/bin/project-smartdns-config.py" "$work/data/config.json" "$work/data/options.json" "$work/data/runtime-config.json"
# A running legacy resolver may have newer rules in RAM than in config.json.
# Prepare the canonical policy offline, so its replacement never serves the
# stale disk snapshot while waiting for the first successful control-plane pull.
policy_exporter=(/usr/local/lib/vpn-panel/bez-panel-server export-smart-dns-policy --file "${VPN_PANEL_SMART_DNS_POLICY:-/etc/vpn-panel/smart-dns-policy.json}")
"${policy_exporter[@]}" > "$work/canonical-policy.json"
policy_revision="$(jq -er '.revision' "$work/canonical-policy.json")"
[[ "$policy_revision" =~ ^[0-9a-f]{64}$ ]] || { echo 'canonical policy revision is invalid' >&2; exit 1; }
[[ -z "${VPN_PANEL_EXPECTED_POLICY_REVISION:-}" || "$policy_revision" = "$VPN_PANEL_EXPECTED_POLICY_REVISION" ]] || { echo 'requested standby policy revision is stale' >&2; exit 1; }
jq -c '{rules,policyRevision:.revision}' "$work/canonical-policy.json" | python3 "$addon/rootfs/usr/bin/apply-smartdns-policy.py" --config "$work/data/config.json" --project-only --expected-revision "$policy_revision"
python3 "$addon/rootfs/usr/bin/project-smartdns-config.py" "$work/data/config.json" "$work/data/options.json" "$work/data/runtime-config.json"
for file in config.json runtime-config.json; do
  jq -e --arg revision "$policy_revision" '.policyRevision == $revision' "$work/data/$file" >/dev/null
done
assert_current_policy_revision() {
  [[ "$("${policy_exporter[@]}" --revision)" = "$policy_revision" ]] || {
    echo 'canonical policy changed during candidate preparation; refusing stale replacement' >&2
    return 1
  }
}
internal_port="$(jq -er '.singbox_internal_port' "$work/data/options.json")"
jq --argjson port "$internal_port" '.inbounds |= map(if .tag == "transparent-edge-http" then .listen_port = $port else . end) | .experimental.clash_api.external_controller = "127.0.0.1:19095" | .log.output = "/dev/stderr"' "$work/data/singbox.json" > "$work/data/singbox.new"
mv "$work/data/singbox.new" "$work/data/singbox.json"
cp "$standby/check-runtime.py" "$work/data/check-runtime.py"
python3 - "$work" "$source_commit" "$source_tree" "$source_version" <<'PY'
import hashlib,json,pathlib,sys
work=pathlib.Path(sys.argv[1])
receipt={'source':'https://github.com/megamen32/vpn-panel','revision':sys.argv[2],'sourceTree':sys.argv[3],'version':sys.argv[4],'binarySha256':{p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in (work/'bin').iterdir()}}
(work/'build-receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n')
PY
phase build-image
docker buildx build --builder default --load --build-arg SOURCE_REVISION="$source_commit" --build-arg SOURCE_TREE="$source_tree" --build-arg SOURCE_VERSION="$source_version" -t "$image" "$work"
image_id="$(docker image inspect "$image" --format '{{.Id}}')"
[[ "$image_id" =~ ^sha256:[0-9a-f]{64}$ ]] || exit 1
docker run --rm -v "$work/data:/data" --entrypoint /usr/bin/sing-box "$image_id" check -c /data/singbox.json
phase isolated-runtime
python3 "$standby/check-runtime.py" --isolated --image "$image_id" --data "$work/data" --expected-revision "$policy_revision" --expected-source-revision "$source_commit" --diagnostics "$root/.tmp/standby-runtime-$stamp"
assert_current_policy_revision
if [[ "$mode" == --check ]]; then printf 'validated revision=%s tree=%s version=%s image=%s policy_revision=%s upstream_profile=%s\n' "$source_commit" "$source_tree" "$source_version" "$image_id" "$policy_revision" "$upstream_profile"; exit 0; fi
phase transfer-candidate
docker save "$image" | ssh -o BatchMode=yes -o ConnectTimeout=10 "$target" 'sudo -n docker load >/dev/null'
# Docker's classic store identifies the config; containerd identifies the manifest.
target_image="$(ssh -o BatchMode=yes -o ConnectTimeout=10 "$target" "sudo -n docker image inspect '$image' --format '{{.Id}}'")"
[[ "$target_image" =~ ^sha256:[0-9a-f]{64}$ ]] || exit 1
if [[ "$target_image" != "$image_id" ]]; then
  source_config="$(docker save "$image_id" | tar -xO manifest.json | jq -er 'select(length==1) | .[0].Config')"
  target_config="$(ssh -o BatchMode=yes -o ConnectTimeout=10 "$target" "sudo -n docker save '$target_image'" | tar -xO manifest.json | jq -er 'select(length==1) | .[0].Config')"
  [[ "$target_config" == "$source_config" && "$source_config" =~ ^blobs/sha256/[0-9a-f]{64}$ ]] || { echo 'transferred image config mismatch' >&2; exit 1; }
  image_id="$target_image"
fi
tar -C "$work/data" -cf - . | ssh -o BatchMode=yes -o ConnectTimeout=10 "$target" "set -eu; sudo -n install -d -m 0700 /etc/vpn-panel/smart-edge-standby/incoming-$stamp; sudo -n tar -C /etc/vpn-panel/smart-edge-standby/incoming-$stamp -xf -"
assert_current_policy_revision
phase target-transaction
ssh -o BatchMode=yes -o ConnectTimeout=10 "$target" "sudo -n bash -s -- '$stamp' '$image_id' '$old_image' '$old_id' '$source_commit' '$source_tree' '$policy_revision' '$upstream_profile'" <<'REMOTE'
set -euo pipefail
stamp="$1" image_id="$2" expected_old="$3" expected_old_id="$4" source_commit="$5" source_tree="$6" expected_revision="$7" upstream_profile="$8"
base=/etc/vpn-panel/smart-edge-standby
name=vpn-smart-edge-standby
old="$name-backup-$stamp"
phase=target-preconditions
phase() { phase="$1"; printf 'STANDBY_PHASE %s\n' "$phase" >&2; }
umask 077
diagnostics="$base/diagnostics-$stamp"
mkdir -m 0700 "$diagnostics"
candidate_id=
candidate_cidfile="$diagnostics/candidate.cid"
docker_bounded() { timeout --kill-after=3s 30s docker "$@"; }
identity_of() { docker_bounded inspect "$1" --format '{{.Id}} {{.Image}}' 2>/dev/null; }
assert_expected_current() {
  local current
  current="$(identity_of "$name" || true)"
  [[ "$current" = "${expected_old_id:+$expected_old_id $expected_old}" ]] || {
    echo 'standby identity changed after the private snapshot; refusing stale deployment' >&2
    return 1
  }
}
claim_candidate() {
  local reference="$name" recorded= proof= observed_id=
  if [[ -f "$candidate_cidfile" && ! -L "$candidate_cidfile" ]]; then
    recorded="$(head -c 65 "$candidate_cidfile")"
    [[ "$recorded" =~ ^[0-9a-f]{64}$ ]] && reference="$recorded"
  fi
  proof="$(docker_bounded inspect "$reference" --format '{{.Id}}|{{.Image}}|{{.Name}}|{{index .Config.Labels "io.bezrabotnyi.owner"}}|{{index .Config.Labels "io.bezrabotnyi.release"}}|{{range .Mounts}}{{if eq .Destination "/data"}}{{.Type}}:{{.Source}}{{end}}{{end}}' 2>/dev/null)" || return 1
  observed_id="${proof%%|*}"
  [[ "$observed_id" =~ ^[0-9a-f]{64}$ ]] || return 1
  [[ ! "$recorded" =~ ^[0-9a-f]{64}$ || "$recorded" = "$observed_id" ]] || return 1
  [[ "$proof" = "$observed_id|$image_id|/$name|vpn-panel-smart-edge-standby|$stamp|bind:$base/incoming-$stamp" ]] || return 1
  candidate_id="$observed_id"
  replacement_started=1
}
exec 8>"$base/install.lock"
flock -w 20 8 || { echo 'another standby installation is running' >&2; exit 1; }
assert_expected_current
actual_old="$expected_old"
old_was_running=false
if [[ -n "$expected_old_id" ]]; then
  old_was_running="$(docker_bounded inspect "$expected_old_id" --format '{{.State.Running}}')"
fi
[[ "$(docker_bounded image inspect "$image_id" --format '{{index .Config.Labels "org.opencontainers.image.revision"}}')" = "$source_commit" ]]
[[ "$(docker_bounded image inspect "$image_id" --format '{{index .Config.Labels "io.bezrabotnyi.source-tree"}}')" = "$source_tree" ]]
for file in config.json runtime-config.json; do
  jq -e --arg revision "$expected_revision" '.policyRevision == $revision' "$base/incoming-$stamp/$file" >/dev/null
done
had_old=0
replacement_started=0
old_stopped=0
rollback() {
  rc=$?
  trap - EXIT
  if [[ "$rc" != 0 ]]; then
    printf 'STANDBY_FAILURE phase=%s exit=%s diagnostics=%s\n' "$phase" "$rc" "$diagnostics" >&2
    # A cidfile may exist even when docker run timed out or lost its reply.
    # Its ID is only eligible after the immutable owner/mount/image proof.
    if claim_candidate; then
      docker_bounded inspect "$candidate_id" >"$diagnostics/failed-inspect.json" 2>&1 || true
      docker_bounded logs --tail 250 "$candidate_id" >"$diagnostics/failed-container.log" 2>&1 || true
      docker_bounded rm -f "$candidate_id" >/dev/null 2>&1 || true
    fi
    printf '{"phase":"%s","exit":%s}\n' "$phase" "$rc" >"$diagnostics/failure.json"
    if [[ -n "$expected_old_id" && "$old_stopped" = 1 ]]; then
      original="$(identity_of "$expected_old_id" || true)"
      current="$(identity_of "$name" || true)"
      if [[ "$original" = "$expected_old_id $expected_old" && ( -z "$current" || "$current" = "$original" ) ]]; then
        if [[ -z "$current" ]]; then
          docker_bounded rename "$expected_old_id" "$name" || true
        fi
        current="$(identity_of "$name" || true)"
        if [[ "$current" = "$original" && "$old_was_running" = true ]]; then
          docker_bounded start "$expected_old_id" >/dev/null || true
        fi
      else
        echo 'STANDBY_ROLLBACK_BLOCKED current name or original identity changed; preserved containers require reconciliation' >&2
      fi
    fi
    if [[ -n "$expected_old_id" ]]; then
      restored="$(identity_of "$name" || true)"
      running="$(docker_bounded inspect "$expected_old_id" --format '{{.State.Running}}' 2>/dev/null || true)"
      if [[ "$restored" = "$expected_old_id $expected_old" && "$running" = "$old_was_running" ]]; then
        printf 'STANDBY_ROLLBACK restored_id=%s restored_image=%s\n' "$expected_old_id" "$expected_old" >&2
      else
        printf 'STANDBY_ROLLBACK_FAILED expected_id=%s expected_image=%s\n' "$expected_old_id" "$expected_old" >&2
      fi
    fi
  fi
  exit "$rc"
}
trap rollback EXIT
phase target-isolated-runtime
python3 "$base/incoming-$stamp/check-runtime.py" --isolated --image "$image_id" --data "$base/incoming-$stamp" --expected-revision "$expected_revision" --expected-source-revision "$source_commit" --diagnostics "$diagnostics/isolated"
phase replace-container
assert_expected_current
if [[ -n "$actual_old" ]]; then
  # Reserve rollback intent before the bounded command: its acknowledgement
  # can be lost after Docker has already stopped or renamed the original.
  old_stopped=1
  docker_bounded stop --time 10 "$expected_old_id" >/dev/null
  docker_bounded rename "$expected_old_id" "$old"
  had_old=1
fi
docker_bounded run -d --cidfile "$candidate_cidfile" --name "$name" --network host --restart unless-stopped --memory 2g --memory-swap 2g --cpus 4 --pids-limit 256 \
  --label io.bezrabotnyi.owner=vpn-panel-smart-edge-standby \
  --label "io.bezrabotnyi.release=$stamp" \
  -v "$base/incoming-$stamp:/data" "$image_id" >/dev/null
claim_candidate || { echo 'candidate ownership was not established; refusing live acceptance' >&2; exit 1; }
phase live-runtime
python3 "$base/incoming-$stamp/check-runtime.py" --container "$candidate_id" --image "$image_id" --expected-revision "$expected_revision" --expected-source-revision "$source_commit" --diagnostics "$diagnostics/live"
options="$base/incoming-$stamp/options.json"
dns_host="$(jq -er '.dns_listen_host' "$options")" dns_port="$(jq -er '.dns_port' "$options")"
edge_host="$(jq -er '.edge_listen_host' "$options")" edge_port="$(jq -er '.edge_port' "$options")"
phase final-identity
claim_candidate
trap - EXIT
printf 'STANDBY_RECEIPT revision=%s tree=%s image=%s container_id=%s policy_revision=%s upstream_profile=%s dns=%s:%s edge=%s:%s\n' "$source_commit" "$source_tree" "$image_id" "$candidate_id" "$expected_revision" "$upstream_profile" "$dns_host" "$dns_port" "$edge_host" "$edge_port"
if [[ "$had_old" = 1 ]]; then
  printf 'rollback identities: candidate=%s preserved=%s release=%s; verify current ownership before removal or rename\n' "$candidate_id" "$expected_old_id" "$stamp"
else
  printf 'rollback identity: candidate=%s release=%s; verify current ownership before removal\n' "$candidate_id" "$stamp"
fi
REMOTE
