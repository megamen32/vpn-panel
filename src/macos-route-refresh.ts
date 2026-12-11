import { bezSmartDnsCorePython } from "./bez-smart-dns-core.js";
/** Uses the existing noninteractive, command-scoped root helper for DNS only. */
export function macosRouteRefreshShell(seedDomains: readonly string[]): string {
  return String.raw`dns_policy_build() {
  "$BEZ_PYTHON" - "$1" "$2" "$3" "$SOCKS_PORT" <<'BEZ_DNS_POLICY'
import json, sys
from pathlib import Path
${bezSmartDnsCorePython}
base, runtime = map(Path, sys.argv[1:3])
result = bez_smart_dns_rules(json.loads(base.read_text()), json.loads(runtime.read_text()) if base != runtime else None, ${JSON.stringify(seedDomains)})
print(json.dumps({"service":sys.argv[3], "socksPort":int(sys.argv[4]), "rules":result}))
BEZ_DNS_POLICY
}
dns_secondary_source() {
  local mode
  mode="$(state_mode)"
  if [[ "$mode" == all || "$mode" == ru ]]; then
    if ! bundle_mode; then
      download_profile_config smart "$1" || return 1
    elif [[ -f "$APP_DIR/config-smart.json" ]]; then
      cp "$APP_DIR/config-smart.json" "$1" || return 1
    fi
  fi
}
dns_policy_cache() {
  "$BEZ_PYTHON" - "$1" "$2" "$APP_DIR" <<'BEZ_DNS_CACHE'
import json, os, sys, tempfile
from pathlib import Path
action, file, directory=sys.argv[1],Path(sys.argv[2]),Path(sys.argv[3])
cache=directory/"smart-dns-applied-policy.json"
try:
    st=Path("/Library/Application Support/BezVPN/smart-dns.json").stat()
    generation=[st.st_dev, st.st_ino, st.st_mtime_ns]
    if action=="load":
        entry=json.loads(cache.read_text())
        if entry.get("generation") != generation: raise ValueError("stale")
        policy=entry["policy"]
        if not isinstance(policy.get("rules"),list): raise ValueError("invalid rules")
        file.write_text(json.dumps(policy))
    else:
        with tempfile.NamedTemporaryFile(mode="w",dir=directory,delete=False) as temp:
            tmp=Path(temp.name)
            try:
                json.dump({"generation":generation,"policy":json.loads(file.read_text())},temp)
                temp.flush()
                os.replace(tmp,cache)
            finally:
                tmp.unlink(missing_ok=True)
except (OSError,ValueError,KeyError,AttributeError):
    sys.exit(1)
BEZ_DNS_CACHE
}
dns_scope_snapshot() {
  "$BEZ_PYTHON" - "$APP_DIR" > "$1" <<'BEZ_DNS_SCOPE'
import json, plistlib, re, subprocess, sys
from pathlib import Path
support=Path("/Library/Application Support/BezVPN")
app=Path(sys.argv[1])
prefs=plistlib.loads(Path("/Library/Preferences/SystemConfiguration/preferences.plist").read_bytes())
location=prefs["Sets"][prefs["CurrentSet"].split("/")[-1]]["Network"].get("Service",{})
# The installed preferences tool reports SCNetworkServiceGetEnabled(), the
# same criterion used by the root helper. A DNS protocol can carry an
# __INACTIVE__ flag even for an enabled service with stored Bez settings.
try:
    current=json.loads(subprocess.check_output([str(app/"network-services"),"list"],timeout=8))
except (OSError,ValueError,subprocess.SubprocessError) as error:
    raise SystemExit("Не удалось подтвердить текущие сетевые службы macOS") from error
enabled={row["id"] for row in current if row.get("enabled")}
managed=[]
for key,service in prefs["NetworkServices"].items():
    dns=service.get("DNS",{})
    if dns.get("ServerAddresses")!=["127.0.0.1"] or dns.get("ServerPort")!=28153:
        continue
    if (key not in location or key not in enabled or
            not re.fullmatch(r"[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}",key)):
        raise SystemExit("macOS не может повторно применить Smart DNS к одной из прежних служб")
    managed.append(key)
if not managed: raise SystemExit("Не удалось подтвердить службы Smart DNS")
if (support/"smart-dns-global").exists(): print("global")
elif (app/"service-smart-dns").exists(): print("scoped")
else: raise SystemExit("Не удалось подтвердить область действия Smart DNS")
print("\n".join(sorted(managed)))
BEZ_DNS_SCOPE
}
dns_apply_scope() {
  local scope="$1" policy="$2" working="$3" mode id
  mode="$(head -n 1 "$scope")"
  if [[ "$mode" == global ]]; then
    run_privileged dns-on < "$policy" || return 1
    # Some installations restore an individual service after enabling all.
    # Restore those exceptions with the helper's per-service snapshot.
    dns_scope_snapshot "$working/observed-scope" || return 1
    while IFS= read -r id; do
      [[ "$id" == global ]] && continue
      if ! grep -Fxq "$id" "$scope"; then
        printf '{"service":"%s"}' "$id" | run_privileged dns-service-off || return 1
      fi
    done < "$working/observed-scope"
  elif [[ "$mode" == scoped ]]; then
    while IFS= read -r id; do
      [[ "$id" == scoped ]] && continue
      "$BEZ_PYTHON" -c 'import json,sys; p=json.load(open(sys.argv[1])); p["service"]=sys.argv[2]; print(json.dumps(p))' "$policy" "$id" > "$working/request.json" || return 1
      run_privileged dns-service-on < "$working/request.json" || return 1
    done < "$scope"
  else
    return 1
  fi
  dns_scope_snapshot "$working/observed-scope" && cmp -s "$scope" "$working/observed-scope" || return 1
  dns_policy_cache save "$policy" || echo "bez: не удалось сохранить копию применённых DNS-правил" >&2
}
routes_refresh_backend() {
  restart_daemon && wait_proxy || return 1
  if vpn_native_configured; then
    local deadline=$((SECONDS + 20))
    until vpn_native_interface >/dev/null; do
      (( SECONDS < deadline )) || return 1
      sleep 0.25
    done
  fi
}
routes_refresh_bez() (
  local kind="$1" stage was_loaded=0 dns_active=0 runtime_changed=0 dns_changed=0
  [[ "$kind" == routes || "$kind" == sites ]] || return 1
  read_ports || return 1
  stage="$(mktemp -d "$APP_DIR/.routes-refresh.XXXXXXXX")" || return 1
  if ! cp -p "$CONFIG_PATH" "$stage/previous.json"; then rm -rf "$stage"; return 1; fi
  loaded && was_loaded=1
  refresh_cleanup() {
    local rc="$?" failed=0
    trap - EXIT INT TERM HUP
    if (( rc != 0 )); then
      if (( runtime_changed )); then
        cp -p "$stage/previous.json" "$stage/restore-runtime" && mv -f "$stage/restore-runtime" "$CONFIG_PATH" || failed=1
        if (( was_loaded )); then routes_refresh_backend || failed=1; fi
      fi
      if (( dns_changed )); then
        run_privileged dns-off && dns_apply_scope "$stage/scope" "$stage/old-policy" "$stage" || failed=1
      fi
    fi
    if (( failed )); then
      echo "bez: восстановление не подтверждено; резервная копия: $stage" >&2
    else
      rm -rf "$stage"
    fi
    return "$rc"
  }
  trap refresh_cleanup EXIT
  trap 'exit 1' HUP INT TERM
  if [[ "$kind" == sites ]] && (( was_loaded )) && smart_dns_configured &&
     launchctl print "system/com.bezrabotnyi.bez-smart-dns" 2>/dev/null | grep 'state = running' >/dev/null; then
    dns_active=1
    run_privileged dns-guard-check >/dev/null || return 1
    dns_scope_snapshot "$stage/scope" || return 1
    dns_secondary_source "$stage/smart.json" || return 1
    if ! dns_policy_cache load "$stage/old-policy"; then
      local source="$stage/previous.json"
      [[ ! -f "$stage/smart.json" ]] || source="$stage/smart.json"
      dns_policy_build "$source" "$stage/previous.json" "" > "$stage/old-policy" || return 1
    fi
  fi
  (materialize_current_config) || return 1
  runtime_changed=1
  if (( dns_active )); then
    local source="$CONFIG_PATH"
    [[ ! -f "$stage/smart.json" ]] || source="$stage/smart.json"
    dns_policy_build "$source" "$CONFIG_PATH" "" > "$stage/new-policy" || return 1
  fi
  if (( was_loaded )); then routes_refresh_backend || return 1; fi
  if (( dns_active )); then
    dns_scope_snapshot "$stage/commit-scope" && cmp -s "$stage/scope" "$stage/commit-scope" || return 1
    dns_changed=1
    run_privileged dns-off && dns_apply_scope "$stage/scope" "$stage/new-policy" "$stage" || return 1
  fi
  echo "bez: правила маршрутизации обновлены"
)
`;
}
