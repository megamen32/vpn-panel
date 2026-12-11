import assert from "node:assert/strict";
import test from "node:test";
import { spawnSync } from "node:child_process";
import { macosRouteRefreshShell } from "../src/macos-route-refresh.js";

const shell = macosRouteRefreshShell(["seed.example"]);
function verify(setup:string,body:string) {
  const testShell = `set -eu
BEZ_PYTHON=/usr/bin/python3
APP_DIR=$(mktemp -d); trap 'rm -rf "$APP_DIR"' EXIT
CONFIG_PATH="$APP_DIR/config.json"
CLI_PATH="$APP_DIR/cli"
SOCKS_PORT=28108
printf '%s\\n' previous > "$CONFIG_PATH"
log(){ echo "$*" >> "$APP_DIR/events"; }
die(){ echo "$*" >&2; exit 1; }
read_ports(){ :; }
loaded(){ return 0; }
restart_daemon(){ log restart; }
wait_proxy(){ log wait; }
vpn_native_configured(){ return 1; }
materialize_current_config(){ echo changed > "$CONFIG_PATH"; log materialize; }
smart_dns_configured(){ return 1; }
`+shell+"\n"+setup+"\n"+body;
  const result=spawnSync("bash",["-c",testShell],{encoding:"utf8",timeout:10000});
  assert.equal(result.status,0,result.stderr);
}
test("refresh preserves a stopped or running backend and rolls back the live Xray after failed verification",()=>{
  verify("",`
loaded(){ return 1; }
routes_refresh_bez routes
test "$(cat "$APP_DIR/events")" = materialize
test "$(cat "$CONFIG_PATH")" = changed
loaded(){ return 0; }; : > "$APP_DIR/events"; echo original > "$CONFIG_PATH"
wait_proxy(){ log wait; test "$(cat "$CONFIG_PATH")" = original; }
if routes_refresh_bez routes; then exit 8;fi
test "$(cat "$CONFIG_PATH")" = original
test "$(cat "$APP_DIR/events")" = "$(printf 'materialize\\nrestart\\nwait\\nrestart\\nwait')"
`);
});
test("alternate Smart policy includes local exact sites and assigned groups exactly once in routing order",()=>{
  verify("",`
cat > "$APP_DIR/smart.json" <<'JSON'
{"routing":{"rules":[{"domain":["domain:existing.example"],"outboundTag":"direct"}]}}
JSON
cat > "$CONFIG_PATH" <<'JSON'
{"routing":{"rules":[{"ruleTag":"bez-site-direct","domain":["full:x.example"],"outboundTag":"direct"},{"ruleTag":"bez-user-abc012345678-y.example","domain":["domain:y.example"],"balancerTag":"bez-user-abc012345678"},{"domain":["domain:ignore.example"],"outboundTag":"direct"}]}}
JSON
dns_policy_build "$APP_DIR/smart.json" "$CONFIG_PATH" "" > "$APP_DIR/output"
python3 - "$APP_DIR/output" <<'PY'
import json,sys
p=json.load(open(sys.argv[1])); assert p["rules"]==[["direct",[],["x.example"]],["proxy",["y.example"],[]],["direct",["existing.example"],[]],["proxy",[],["seed.example"]]]
PY
dns_policy_build "$CONFIG_PATH" "$CONFIG_PATH" "" > "$APP_DIR/output"
test "$(rg -o x.example "$APP_DIR/output" | wc -l)" = 1
`);
});

test("scoped DNS refresh reactivates both exact services and replays the old DNS policy and running Xray after partial failure",()=>{
  verify(`
smart_dns_configured(){ :; }
launchctl(){ echo 'state = running'; }
dns_secondary_source(){ :; }
scope1=00000000-0000-0000-0000-000000000001
scope2=00000000-0000-0000-0000-000000000002
printf 'scoped\\n%s\\n%s\\n' "$scope1" "$scope2" > "$APP_DIR/want"
cp "$APP_DIR/want" "$APP_DIR/current"
dns_scope_snapshot(){ cat "$APP_DIR/current" > "$1"; }
dns_policy_cache(){
  if [[ "$1" == load ]]; then echo '{"rules":[["proxy",[],["old.example"]]]}' > "$2"; else :; fi
}
dns_policy_build(){ echo '{"rules":[["proxy",[],["new.example"]]]}'; }
run_privileged(){
  case "$1" in
    dns-guard-check) return 0 ;;
    dns-off) log dns-off; echo scoped > "$APP_DIR/current" ;;
    dns-service-on)
      local input; input=$(cat)
      local id; id=$(python3 -c 'import json,sys;print(json.load(sys.stdin)["service"])' <<< "$input")
      if [[ "$input" == *new.example* && "$id" == "$scope2" ]]; then log fail-new; return 1; fi
      if [[ "$input" == *old.example* ]]; then log restore-old; fi
      echo "$id" >> "$APP_DIR/current";;
    *) return 1;;
  esac
}
`,`
if routes_refresh_bez sites; then exit 5; fi
cmp "$APP_DIR/current" "$APP_DIR/want"
test "$(cat "$CONFIG_PATH")" = previous
test "$(grep -c restore-old "$APP_DIR/events")" = 2
grep -q fail-new "$APP_DIR/events"
`);
});
test("global DNS refresh preserves services that the user had individually excluded",()=>{
  verify(`
scope1=00000000-0000-0000-0000-000000000001
scope2=00000000-0000-0000-0000-000000000002
printf 'global\\n%s\\n' "$scope1" > "$APP_DIR/want"
echo '{"rules":[]}' > "$APP_DIR/policy"
dns_scope_snapshot(){ cat "$APP_DIR/current" > "$1"; }
dns_policy_cache(){ :; }
run_privileged(){
  case "$1" in
    dns-on) printf 'global\\n%s\\n%s\\n' "$scope1" "$scope2" > "$APP_DIR/current" ;;
    dns-service-off)
      local inp; inp=$(cat)
      [[ "$inp" == *"$scope2"* ]] || return 1
      grep -Fvx "$scope2" "$APP_DIR/current" > "$APP_DIR/tmp"; mv "$APP_DIR/tmp" "$APP_DIR/current";;
    *) return 1;;
  esac
}
`,`
dns_apply_scope "$APP_DIR/want" "$APP_DIR/policy" "$APP_DIR"
cmp "$APP_DIR/want" "$APP_DIR/current"
`);
});
