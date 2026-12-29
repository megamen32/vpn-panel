#!/bin/bash
# Compare the dry-run handoff to synthetic LAN outputs without SSH or Docker.
set -euo pipefail
cd "$(dirname "$0")/../../.."
contract=rust/bez-panel-server/tests/lan44-contract.json
export BEZ_PANEL_BIN="$(realpath "${1:-rust/bez-panel-server/target/debug/bez-panel-server}")"
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
mkdir -p "$root"/{bin,scripts,deploy/{server-88,server-100/systemd}}
cp scripts/deploy-server44-lan-smart-edge.sh "$root/scripts/"
cp deploy/server-88/telegram-transparent-lane.json "$root/deploy/server-88/"
touch "$root/deploy/server-100/systemd/vpn-fi-ssh-via-us-to-server44.service"
for cmd in ssh scp node npm tsx; do ln -s /bin/false "$root/bin/$cmd"; done
cat > "$root/bin/docker" <<'DOCKER'
#!/bin/bash
set -eu
test "$3" = -v
cp "${4%%:*}" "$CAPTURE"
DOCKER
chmod +x "$root/bin/docker"
umask 077
export VPN_PANEL_SECURE_CONFIG="$root/secure" VPN_PANEL_INFRA_CONFIG="$root/infra"
export LAN_SMART_EDGE_LISTEN_IP=192.0.2.44 LAN_SMART_EDGE_SOURCE_CONFIG='custom source.json'
export LAN_SMART_EDGE_REGIONAL_CONFIG='regional.json'
for enabled in false true; do
  jq '.base' "$contract" > "$root/$LAN_SMART_EDGE_SOURCE_CONFIG"
  jq '.regional' "$contract" > "$root/$LAN_SMART_EDGE_REGIONAL_CONFIG"
  jq '.infra' "$contract" > "$root/infra"
  jq --arg key "$enabled" '.[$key].secure' "$contract" > "$root/secure"
  jq --arg key "$enabled" '.[$key]["expected.json"]' "$contract" > "$root/expected.json"
  rm -f "$root/actual.json"
  CAPTURE="$root/actual.json" PATH="$root/bin:/usr/bin:/bin" DATABASE_URL=unused bash "$root/scripts/deploy-server44-lan-smart-edge.sh" --dry-run
  diff -u <(jq -S . "$root/expected.json") <(jq -S . "$root/actual.json")
done

# Exercise the privileged branch without touching the host config or running sudo.
cat > "$root/bin/sudo" <<'SUDO'
#!/bin/bash
set -eu
test "$1" = -n
test "$VPN_PANEL_SECURE_CONFIG" = /etc/vpn-panel/secure.json
test "$3" = "$BEZ_PANEL_BIN"
test "$4 $5" = "render-deploy lan44"
keep=${2#--preserve-env=}
shift 2
args=()
for name in ${keep//,/ }; do args+=("$name=${!name}"); done
exec env -i PATH="$PATH" "${args[@]}" VPN_PANEL_SECURE_CONFIG="$FIXTURE" "$@"
SUDO
chmod +x "$root/bin/sudo"
export PATH="$root/bin:/usr/bin:/bin" DATABASE_URL=unused CAPTURE="$root/default.json"
export FIXTURE="$VPN_PANEL_SECURE_CONFIG"
unset VPN_PANEL_SECURE_CONFIG
bash "$root/scripts/deploy-server44-lan-smart-edge.sh" --dry-run
diff -u <(jq -S . "$root/expected.json") <(jq -S . "$CAPTURE")

export VPN_PANEL_SECURE_CONFIG="$FIXTURE" CAPTURE="$root/rejected.json"
reject() {
  if bash "$root/scripts/deploy-server44-lan-smart-edge.sh" --dry-run; then exit 1; fi
  test ! -e "$CAPTURE"
}
LAN_SMART_EDGE_LISTEN_IP=localhost reject
printf '%s\n' '{"outbounds":[{"tag":"to-fi-reality"}]}' > "$root/regional.json"
reject
