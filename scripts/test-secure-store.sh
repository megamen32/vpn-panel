#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
[[ $(id -un) == vpnuser ]]
base=$(mktemp -d "${TMPDIR:?set private scratch}/store.XXXXXX")
trap 'sudo -n rm -rf -- "$base"' EXIT
dir=$base/panel
sudo -n install -d -o root -g vpnuser -m 0750 "$dir"
file=$dir/secure.json
umask 077
echo '{"vps_list":[],"keep":42,"nodes":[{"id":"vpn2"},{"id":"vusa"},{"id":"finland"}]}' > "$base/input"
sudo -n install -o vpnuser -g vpnuser -m 0600 "$base/input" "$file"
prep() { sudo -n python3 -I scripts/prepare-secure-store.py "$1" "$dir"; }
check() {
  [[ $(stat -c %U:%G:%a "$dir") == root:vpnuser:750 ]]
  [[ $(stat -Lc %U:%G:%a "$file") == vpnuser:vpnuser:600 ]]
  [[ ! -w $dir ]]
}
check
if touch "$file.lock" 2>/dev/null; then exit 1; fi
echo 'Service cannot create sibling lock'
prep apply
prep apply
check
[[ -L $file && $(stat -c %U:%G:%a "$dir/secure-store") == vpnuser:vpnuser:700 ]]
cmp "$base/input" "$file"
reconcile=$PWD/scripts/reconcile-vps-registry.mjs
mkdir "$base/deploy"
node -e 'console.log(JSON.stringify(Object.fromEntries(["vpn2","vusa","finland"].map(endpoint =>
  [endpoint,{endpoint,address:"origin",domain:"example.test"}]))))' > "$base/deploy/vpn-fleet.json"
export BEZ_PANEL_BIN="${BEZ_PANEL_BIN:?set absolute path to the built Rust panel}"
[[ $BEZ_PANEL_BIN = /* && -x $BEZ_PANEL_BIN ]]
apply_registry() { (cd "$base" && VPN_PANEL_SECURE_CONFIG="$file" node "$reconcile" --apply); }
lock=$dir/secure-store/secure.json.lock
if (flock -x 9 && apply_registry) 9>>"$lock" 2>"$base/error"; then exit 1; fi
grep -q 'secure config lock unavailable' "$base/error"
cmp "$base/input" "$file"
inode=$(stat -Lc %i "$file")
apply_registry > "$base/result"
[[ -L $file && $(stat -Lc %i "$file") != "$inode" ]]
check
backups=("$dir"/secure-store/secure.json.bak-vps-registry-*)
[[ ${#backups[@]} == 1 && -f ${backups[0]} && ! -L ${backups[0]} ]]
cmp "$base/input" "${backups[0]}"
if prep rollback; then exit 1; fi
[[ -L $file ]]
mkdir -m 700 "$base/archive"
mv -- "${backups[0]}" "$base/archive/"
inode=$(stat -Lc %i "$file")
BP_STORE_FIXTURE="$file" cargo test --manifest-path rust/bez-panel-server/Cargo.toml --bin bez-panel-server --locked --features subscription-pg-sqlx prepared_store_write -- --ignored
[[ -L $file && $(stat -Lc %i "$file") != "$inode" ]]
check
node -e 'const c=JSON.parse(require("fs").readFileSync(process.argv[1]));require("assert")(c.keep===42 && c.nodes.length===3 && c.nodes.every(n=>n.address==="origin") && c.vps_list[0].label==="latest")' "$file"
cp "$file" "$base/latest"
[[ $(stat -c %U:%G:%a "$lock") == vpnuser:vpnuser:600 ]]
if (flock -x 9; prep rollback) 9>>"$lock"; then exit 1; fi
[[ -L $file ]]
prep rollback
prep rollback
check
[[ ! -L $file && ! -e $dir/secure-store ]]
cmp "$file" "$base/latest"
sudo -n install -d -o vpnuser -g vpnuser -m 0700 "$dir/secure-store"
cp "$base/input" "$dir/secure-store/secure.json"
if prep apply; then exit 1; fi
cmp "$file" "$base/latest"
cmp "$dir/secure-store/secure.json" "$base/input"
echo 'Rust reconciliation via Node, atomic admin replacement, lock contention and latest rollback passed'
