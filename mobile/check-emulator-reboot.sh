#!/usr/bin/env bash
# Run after an emulator has a working BezVPN connection and a HTTPS probe.
set -euo pipefail

serial=${1:?emulator serial, such as emulator-5554}
mode=${2:?normal or always-on}
probe=${3:?absolute path to curl on the emulator}
ca=${4:?absolute path to its CA bundle on the emulator}
site=${5:?HTTPS test URL}
package=com.bezrabotnyi.mobile

[[ $serial =~ ^emulator-[0-9]+$ ]] || { echo "Refusing to reboot a non-emulator" >&2; exit 1; }
adb=(adb -s "$serial")
on_device() { "${adb[@]}" shell "$@"; }
[[ $(on_device getprop ro.kernel.qemu) == 1 ]] || { echo "Not an Android emulator" >&2; exit 1; }
actual=$(on_device settings get secure always_on_vpn_app)
case $mode:$actual in
    normal:null|always-on:"$package") ;;
    *) echo "Unexpected Always-on VPN setting for $mode: $actual" >&2; exit 1;;
esac
vpn_active() {
    on_device dumpsys vpn_management | grep -Fx "    Active package name: $package"
}
vpn_active
before=$(on_device settings get global boot_count)
"${adb[@]}" reboot
timeout 120 "${adb[@]}" wait-for-device
# No launch of BezVPN: only dismiss the emulator's swipe lock after boot.
for _ in {1..60}; do
    [[ $(on_device getprop sys.boot_completed) != 1 ]] || break
    sleep 2
done
after=$(on_device settings get global boot_count)
[[ $before =~ ^[0-9]+$ && $after =~ ^[0-9]+$ && $after -gt $before ]]
on_device input keyevent KEYCODE_MENU
for _ in {1..30}; do
    vpn_active && break
    sleep 2
done
vpn_active >/dev/null
# Quote the actual arguments for the shell on the emulator, not just this host.
remote=$(printf '%q ' "$probe" --fail --silent --show-error --cacert "$ca" --max-time 15 --output /dev/null --write-out '%{http_code}' "$site")
status=$(on_device "$remote")
[[ $status =~ ^2[0-9][0-9]$ ]]
printf '%s: boot %s → %s, %s active, HTTPS %s\n' "$mode" "$before" "$after" "$package" "$status"
