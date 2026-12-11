# Source this file from bash/zsh to use the workspace-local vpn command.
# Usage: source /path/to/vpn/env.sh

if [ -n "${ZSH_VERSION:-}" ]; then
  _vpn_source="${(%):-%x}"
else
  _vpn_source="${BASH_SOURCE[0]:-$0}"
fi

_vpn_dir="$(cd -P -- "$(dirname -- "$_vpn_source")" >/dev/null 2>&1 && pwd -P)"

_vpn_run() {
  if [ -x "$_vpn_dir/vpn" ]; then
    "$_vpn_dir/vpn" "$@"
  else
    "${VPN_PYTHON:-python3}" "$_vpn_dir/vpn_tools.py" "$@"
  fi
}

vpn() {
  _vpn_run "$@"
}

# If this vpn copy already has a running proxy, make ordinary commands use it.
_vpn_proxy_exports="$(_vpn_run proxy 2>/dev/null || true)"
if [ -n "$_vpn_proxy_exports" ]; then
  eval "$_vpn_proxy_exports"
fi
unset _vpn_proxy_exports
