import {readFileSync,writeFileSync} from "node:fs";
import {join,resolve} from "node:path";
import {pathToFileURL} from "node:url";

function rawExport(source,name) {
  const marker="export const "+name+" = String.raw"+String.fromCharCode(96);
  const items=source.split(marker);
  if (items.length!==2 || !items[1].endsWith(String.fromCharCode(96)+";\n")) throw Error("cannot load exact "+name);
  return items[1].slice(0,-3);
}

export function renderWatchdogFileCandidate(setupSource,recoverySource) {
  const reader=rawExport(recoverySource,"macosSetupRecoveryPython");
  const actualSetup=rawExport(setupSource,"macosPackagedSetupShell")
    .replaceAll("$"+'{\"$\"}',"$").replaceAll("$"+"{macosSetupRecoveryPython}",reader);
  if (actualSetup.includes("$"+"{macosSetupRecoveryPython}")) throw Error("native replay generation is unresolved");
  return String.raw`#!/bin/bash
set -euo pipefail
umask 077
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
CLI_DIR="$HOME/.local/bin"; CLI_PATH="$CLI_DIR/bez"
APP_DIR="$HOME/Library/Application Support/BezVPN"; GEO_DIR="$APP_DIR/bin"
CONFIG_PATH="$APP_DIR/config.json"; BASE_CONFIG_PATH="$APP_DIR/config-base.json"
STATE_PATH="$APP_DIR/state"; PORT_STATE="$APP_DIR/ports"; PROXY_STATE="$APP_DIR/proxy-state"
XRAY_BIN="$APP_DIR/bin/xray"; WEB_UI_PATH="$APP_DIR/web-ui.py"
TRAY_BIN="$APP_DIR/bez-tray"; TRAY_SOURCE="$APP_DIR/tray.swift"
launch="$HOME/Library/LaunchAgents"
PLIST_PATH="$launch/com.bezrabotnyi.bez.plist"; LABEL=com.bezrabotnyi.bez
WEB_PLIST_PATH="$launch/com.bezrabotnyi.bez-web.plist"; WEB_LABEL=com.bezrabotnyi.bez-web
TRAY_PLIST_PATH="$launch/com.bezrabotnyi.bez-tray.plist"; TRAY_LABEL=com.bezrabotnyi.bez-tray
WEB_PYTHON_PLIST_PATH="$APP_DIR/com.bezrabotnyi.bez-web-python.plist"
WEB_OLD_PYTHON_PLIST_PATH="$launch/com.bezrabotnyi.bez-web-python.plist"; WEB_PYTHON_LABEL=com.bezrabotnyi.bez-web-python
WEB_OLD_AUTOHEAL_PLIST_PATH="$launch/com.bezrabotnyi.bez-rust-autoheal.plist"; WEB_OLD_AUTOHEAL_LABEL=com.bezrabotnyi.bez-rust-autoheal
LAUNCH_DOMAIN="gui/$(id -u)"; BEZ_PYTHON=/usr/bin/python3; CLI_VERSION=fixture; CLI_LATEST_VERSION=fixture
need_macos() { [[ "$(uname -s)" == Darwin ]]; }
die() { echo "$*" >&2; exit 1; }
installed() { [[ -x "$CLI_PATH" ]]; }
loaded() { launchctl print "$LAUNCH_DOMAIN/$LABEL" >/dev/null 2>&1; }
web_loaded() { launchctl print "$LAUNCH_DOMAIN/$WEB_LABEL" >/dev/null 2>&1; }
tray_loaded() { launchctl print "$LAUNCH_DOMAIN/$TRAY_LABEL" >/dev/null 2>&1; }
system_proxy_active() { return 1; }
activate_native_cli() { die "the fixture must never reach inner bootstrap"; }
` + "\n" + actualSetup + "\n" + String.raw`
case "$1" in
  setup)
    if [[ -z "$BEZ_RUNTIME_LOCK_FD" ]]; then exit 13; fi
    setup_bez ;;
  update)
    # The fixture interrupts the shipped outer setup after real owned writes,
    # before the production bootstrap/service/network stages; no fake watchdog.
    config="$(mktemp "$APP_DIR/.owned-config.XXXXXXXX")"
    printf 'candidate configuration\n' > "$config"
    setup_replace_managed "$config" "$CONFIG_PATH"
    plist="$(mktemp "$launch/.owned-web.XXXXXXXX")"
    # Same fixed Label and admitted serve argv as native ownership checks; never bootstrapped.
    /usr/bin/python3 -I -c 'import plistlib,sys; plistlib.dump({"Label":sys.argv[2],"ProgramArguments":[sys.argv[1],"serve"],"Disabled":True},sys.stdout.buffer)' "$BEZ_SETUP_STAGED_CLI" "$WEB_LABEL" > "$plist"
    setup_replace_managed "$plist" "$WEB_PLIST_PATH"
    if [[ "$BEZ_JOINT_EXPIRY_FIXTURE" == 1 ]]; then
      if [[ "$BEZ_JOINT_GUARDED_FD" == 1 ]]; then
        /usr/bin/python3 -I scripts/check-macos-guarded-fd-holder.py "$BEZ_SETUP_WATCHDOG_DIR" "$BEZ_JOINT_UTUN_READY" > "$BEZ_JOINT_UTUN_READY.log" 2>&1 &
        for _try in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16; do [[ -s "$BEZ_JOINT_UTUN_READY" ]] && break; sleep 0.5; done
        [[ -s "$BEZ_JOINT_UTUN_READY" ]] || { cat "$BEZ_JOINT_UTUN_READY.log" >&2; exit 1; }
        /usr/bin/sudo -n /Library/PrivilegedHelperTools/com.bezrabotnyi.bez fixture-utun-dns-apply < "$BEZ_JOINT_UTUN_READY"
      else
        /usr/bin/sudo -n /Library/PrivilegedHelperTools/com.bezrabotnyi.bez fixture-network-apply
      fi
      if [[ "$BEZ_JOINT_GUARDED_FD" == 1 ]]; then
        /usr/bin/python3 -I scripts/macos-fixture-uptime.py "$BEZ_JOINT_EXPIRY_FAULT_CLOCK"
      else
      /usr/bin/python3 -I -c 'import sys,time; open(sys.argv[1],"x").write(str(time.monotonic()))' "$BEZ_JOINT_EXPIRY_FAULT_CLOCK"
      fi
    fi
    kill -KILL "$PPID"
    ;;
  *) exit 2 ;;
esac
`.replaceAll('$BEZ_RUNTIME_LOCK_FD"', '$'+'{BEZ_RUNTIME_LOCK_FD:-}"').replaceAll('$BEZ_JOINT_EXPIRY_FIXTURE"', '$'+'{BEZ_JOINT_EXPIRY_FIXTURE:-0}"').replaceAll('$BEZ_JOINT_GUARDED_FD"', '$'+'{BEZ_JOINT_GUARDED_FD:-0}"');
}

function main() {
  const [command,directory]=process.argv.slice(2);
  if (command!=="render" || !directory) throw Error("expected render DIR");
  const read=(name)=>readFileSync(new URL("../"+name,import.meta.url),"utf8");
  writeFileSync(join(directory,"candidate"),renderWatchdogFileCandidate(
    read("src/macos-packaged-setup.ts"),read("src/macos-setup-recovery.ts")), {mode:0o700});
  const swift=rawExport(read("src/macos-network-control.ts"),"macosNetworkControlSwift");
  if (swift.includes("$"+"{")) throw Error("network-control fixture has unresolved interpolation");
  writeFileSync(join(directory,"network-control.swift"),swift);
}
if (process.argv[1] && import.meta.url===pathToFileURL(resolve(process.argv[1])).href) main();
