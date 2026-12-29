#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
if grep -En 'node_modules|\b(tsx|npm|npx)\b|src/cli/' scripts/deploy-all.sh; then exit 1; fi
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
mkdir -p "$root"/{scripts,bin,deploy/{vpn2/xray,vusa/xray,server-88/xray,server-44/sing-box}}
cp scripts/deploy-all.sh "$root/scripts/"
cd "$root"
for cmd in ssh scp curl sudo node npm tsx; do ln -s /bin/false "bin/$cmd"; done
cat > bin/panel <<'SH'
#!/bin/bash
echo "$*" >> calls
case "$1" in
  render-deploy) echo '{"inbounds":[],"routing":{"rules":[]},"target":"'"$2"'"}' ;;
  render-test-plan) test "$2" = "$PWD/vpn-testing/test-plan.json" ;;
  *) exit 1 ;;
esac
SH
chmod +x bin/panel
touch secure infra
env -i VPN_PANEL_SECURE_CONFIG="$root/secure" VPN_PANEL_INFRA_CONFIG="$root/infra" PATH="$root/bin:/usr/bin:/bin" BEZ_PANEL_BIN="$root/bin/panel" VPN2_PROXY_PASSWORD=fixture TMPDIR="$root" bash scripts/deploy-all.sh --dry-run vpn2
python3 - <<'PY'
import json,pathlib
for target,folder in zip(['de','us','server88','server44'],['vpn2/xray','vusa/xray','server-88/xray','server-44/sing-box']):
    cfg=json.loads(pathlib.Path('deploy',folder,'config.json').read_text())
    assert cfg['target']==target
    if target=='de': assert len(cfg['inbounds'])==2
assert [line.split()[:2] for line in open('calls') if line.startswith('render-deploy')] == [['render-deploy',k] for k in ['telegram-validation','telegram-candidate','de','us','server88','server44']]
assert 'render-test-plan ' in open('calls').read()
PY
