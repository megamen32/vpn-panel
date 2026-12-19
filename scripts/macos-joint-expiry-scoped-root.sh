#!/bin/bash
# Called only by the disposable fixed root test helper, not installed by BezVPN.
set -euo pipefail
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
umask 077
support="/Library/Application Support/BezVPN"
owned="$support/isolated-expiry"
dns="$support/smart-dns-preferences"
scope=198.18.254.249
route_row() {
  /usr/sbin/netstat -rn -f inet | /usr/bin/awk -v d="$scope" '$1==d||$1==d"/32"{print $1,$2,$3,$4}'
}
case "$1" in
  fixture-network-apply)
    [[ -z "$(route_row)" && ! -e "$support/vpn-tun.json" && ! -e "$support/smart-dns-pending.json" ]]
    /usr/sbin/netstat -rn -f inet | /usr/bin/grep -E '^Destination[[:space:]]+Gateway[[:space:]]+Flags[[:space:]]+Netif' >/dev/null
    "$dns" watchdog-preimage > "$owned/before.json"
    /sbin/route -n add -host "$scope" 127.0.0.1 >/dev/null
    row="$(route_row)"
    [[ "$row" =~ ^198\.18\.254\.249(/32)?[[:space:]]127\.0\.0\.1[[:space:]][A-Za-z]*G[A-Za-z]*H[A-Za-z]*[[:space:]]lo0$ ]]
    printf '%s\n' "$row" > "$support/vpn-tun.json"
    printf 'fixture pending\n' > "$support/smart-dns-pending.json"
    "$dns" fixture-apply
    "$dns" watchdog-preimage > "$owned/applied.json"
    ! /usr/bin/cmp -s "$owned/before.json" "$owned/applied.json"
    /usr/bin/grep -F '127.0.0.1' "$owned/applied.json" >/dev/null
    ;;
  fixture-utun-dns-apply)
    IFS= read -r -t 2 -n 16 name || [[ -n "$name" ]]
    [[ "$name" =~ ^utun[0-9]{1,6}$ && ! -e "$support/vpn-tun.json" && ! -e "$support/smart-dns-pending.json" ]]
    [[ -s "$support/native-xray-guarded-route-generation" ]]
    row="$(route_row)"
    [[ -n "$row" && "$row" != *$'\n'* && "${row##* }" == "$name" ]]
    printf '%s\n' "$name" > "$owned/guarded-utun"
    printf 'guarded utun\n' > "$support/vpn-tun.json"
    "$dns" watchdog-preimage > "$owned/before.json"
    printf 'fixture pending\n' > "$support/smart-dns-pending.json"
    "$dns" fixture-apply
    "$dns" watchdog-preimage > "$owned/applied.json"
    ! /usr/bin/cmp -s "$owned/before.json" "$owned/applied.json"
    /usr/bin/grep -F '127.0.0.1' "$owned/applied.json" >/dev/null
    ;;
  dns-off)
    [[ -f "$support/smart-dns-pending.json" ]] || exit 0
    "$dns" fixture-restore
    "$dns" watchdog-preimage > "$owned/restored.json"
    /usr/bin/cmp -s "$owned/before.json" "$owned/restored.json"
    /bin/rm "$support/smart-dns-pending.json"
    ;;
  vpn-off)
    [[ -f "$support/vpn-tun.json" ]] || exit 0
    if [[ -f "$owned/guarded-utun" ]]; then
      # Real utun lifetime is owned by the descriptor holder. Never route-delete
      # an unknown row; query the fixed production broker for exact absence.
      [[ -z "$(route_row)" ]]
      "$support/runtime/bez-native-xray" verify-routes-off --owner-uid "$SUDO_UID" < "$owned/guarded-utun"
      /bin/rm "$support/vpn-tun.json"
      exit 0
    fi
    row="$(route_row)"
    if [[ -n "$row" ]]; then
      [[ "$row" == "$(cat "$support/vpn-tun.json")" ]]
      /sbin/route -n delete -host "$scope" 127.0.0.1 >/dev/null
    fi
    [[ -z "$(route_row)" ]]
    /bin/rm "$support/vpn-tun.json"
    ;;
  *) exit 2 ;;
esac
