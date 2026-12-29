#!/bin/bash
# Exercise both callers of the network runner with only the listed tools.
set -euo pipefail
cd "$(dirname "$0")/.."
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
mkdir "$root"/{bin,scripts,results,vpn-testing}
cp scripts/{auto-endpoint-check.sh,quick-health-check.sh,run-network-test.sh,apply-endpoint-health.py} "$root/scripts/"
for tool in bash dirname mkdir mktemp rm date python3 jq timeout find sort tail cat; do
  ln -s "$(type -P "$tool")" "$root/bin/$tool"
done
(
cd "$root"
touch .env
cat > bin/panel <<'SH'
#!/bin/bash
[[ $1 == render-test-plan ]] || exit 1
echo rendered >> calls
echo '{"testTargets":[{"id":"lan-server44","runner":"ssh","sshHost":"fixture.invalid","sshPort":22,"mode":"docker","engine":"xray"}]}' > "$2"
SH
cat > bin/ssh <<'SH'
#!/bin/bash
case ${!#} in
  umask*) cat >/dev/null ;;
  *unified_runner.py*) echo measured >> calls ;;
esac
SH
cat > bin/scp <<'SH'
#!/bin/bash
case ${!#} in
  "$RESULTS_DIR"/*) echo '{"endpoints":[{"endpoint":"fixture","checks":[{"id":"telegram","label":"Telegram","code":200,"reachable":true}]}]}' > "${!#}" ;;
esac
SH
cat > bin/curl <<'SH'
#!/bin/bash
body=${!#}
[[ $* == *'/api/admin/endpoint-health'* && -s ${body#@} ]] || exit 1
echo published >> calls
SH
chmod +x bin/{panel,ssh,scp,curl}
for entry in auto-endpoint-check quick-health-check; do
  env -i PATH="$root/bin" RESULTS_DIR="$root/results" HEALTH_APPLY_PROFILES=0 \
    VPN_PANEL_HEALTH_API_KEY=fixture VPN_TOKEN=fixture DATABASE_URL=fixture \
    BEZ_PANEL_BIN="$root/bin/panel" bash "scripts/$entry.sh"
done
diff -u <(printf 'rendered\nmeasured\npublished\n%.0s' 1 2) calls
)
bash rust/bez-panel-server/tests/deploy_cli.sh
