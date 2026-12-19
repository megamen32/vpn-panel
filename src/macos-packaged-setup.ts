import { macosSetupRecoveryPython } from "./macos-setup-recovery.js";

/** User setup entrypoint used by the generic desktop application. */
export const macosPackagedSetupShell = String.raw`setup_recovery_driver() {
  "$BEZ_PYTHON" -I -c '${macosSetupRecoveryPython}' "$@"
}
setup_replace_managed() {
  local prepared="$1" target="$2"
  if [[ -z "${"$"}{BEZ_SETUP_RECOVERY_NONCE:-}" ]]; then mv -f "$prepared" "$target"; return $?; fi
  setup_recovery_driver replace "$prepared" "$target" "${"$"}{BEZ_RUNTIME_LOCK_FD:-}" "$CLI_DIR" "$APP_DIR" \
    "$BEZ_SETUP_RECOVERY_NONCE" "$BEZ_SETUP_PREIMAGE_SHA" \
    "$CLI_PATH" "$CONFIG_PATH" "$BASE_CONFIG_PATH" "$WEB_PLIST_PATH" "$TRAY_PLIST_PATH"
}
setup_recover_files() {
  [[ $# -eq 2 ]] || { echo "usage: bez setup-recover NONCE PREIMAGE_SHA256" >&2; return 2; }
  setup_recovery_driver recover "$CLI_DIR" "$APP_DIR" "$1" "$2" \
    "$CLI_PATH" "$CONFIG_PATH" "$BASE_CONFIG_PATH" "$WEB_PLIST_PATH" "$TRAY_PLIST_PATH"
}
setup_bez() (
  need_macos
  [[ "$(id -u)" -ne 0 ]] || die "run Bez setup as your macOS user"
  local source="${"$"}{BEZ_SETUP_STAGED_CLI:-}" stage was_installed=0 was_xray=0 was_web=0 was_tray=0 was_global=0 was_python_web=0 was_old_autoheal=0
  [[ -n "$source" && "$source" == "$0" && -f "$source" && ! -L "$source" ]] || die "setup requires its downloaded candidate"
  [[ "$(stat -f '%u' "$source")" == "$(id -u)" ]] || die "setup candidate belongs to a different user"
  /bin/bash -n "$source" || die "invalid setup candidate"
  [[ -z "$CLI_LATEST_VERSION" || "$CLI_VERSION" == "$CLI_LATEST_VERSION" ]] || die "installer version mismatch"
  installed && was_installed=1
  loaded && was_xray=1
  web_loaded && was_web=1
  tray_loaded && was_tray=1
  launchctl print "$LAUNCH_DOMAIN/$WEB_PYTHON_LABEL" >/dev/null 2>&1 && was_python_web=1
  launchctl print "$LAUNCH_DOMAIN/$WEB_OLD_AUTOHEAL_LABEL" >/dev/null 2>&1 && was_old_autoheal=1
  if [[ -e "$PROXY_STATE" ]] && system_proxy_active; then was_global=1; fi
  mkdir -p "$CLI_DIR" "$APP_DIR"
  stage="$(mktemp -d "$CLI_DIR/.bez-setup.XXXXXXXX")" || return 1
  chmod 700 "$stage"
  local paths=("$CLI_PATH" "$BASE_CONFIG_PATH" "$CONFIG_PATH" "$STATE_PATH" "$PORT_STATE" "$PROXY_STATE" "$APP_DIR/service-proxies.plist" "$XRAY_BIN"
    "$WEB_UI_PATH" "$APP_DIR/network-services" "$APP_DIR/network-services.swift" "$TRAY_BIN" "$TRAY_SOURCE"
    "$PLIST_PATH" "$WEB_PLIST_PATH" "$TRAY_PLIST_PATH" "$APP_DIR/auto-route-cache.json" "$APP_DIR/native-client.json"
    "$WEB_PYTHON_PLIST_PATH" "$WEB_OLD_PYTHON_PLIST_PATH" "$WEB_OLD_AUTOHEAL_PLIST_PATH"
    "$APP_DIR/com.bezrabotnyi.bez-web-python.previous.plist" "$APP_DIR/com.bezrabotnyi.bez-rust-autoheal.previous.plist"
    "$GEO_DIR/geoip.dat" "$GEO_DIR/geosite.dat" "$APP_DIR/geo-stamp")
  local index=0 path backup
  for path in "${"$"}{paths[@]}"; do
    backup="$stage/file-$index"
    if [[ "$path" == "$CLI_PATH" && -L "$path" ]]; then
      cp -pPR "$path" "$backup" || { rm -rf "$stage"; return 1; }
    elif [[ -e "$path" ]]; then
      cp -p "$path" "$backup" || { rm -rf "$stage"; return 1; }
    fi
    index=$((index + 1))
  done
  setup_digest() {
    local result
    result="$(/usr/bin/shasum -a 256 "$1")" || return 1
    result="${"$"}{result%% *}"
    [[ "$result" =~ ^[0-9a-f]{64}$ ]] || return 1
    printf '%s' "$result"
  }
  setup_preimage() {
    local runtime="$HOME/.local/lib/bez-rust/current" runtime_kind=absent runtime_value=""
    local candidate_digest kind evidence index=0 path backup
    if [[ -L "$runtime" ]]; then
      runtime_kind=symlink
      runtime_value="$(/usr/bin/readlink "$runtime")" || return 1
    elif [[ -e "$runtime" ]]; then runtime_kind=unrecognized; fi
    candidate_digest="$(setup_digest "$stage/candidate")" || return 1
    # NUL framing avoids ambiguity for normal home paths with whitespace.
    # This is evidence for replay, never permission to replace a newer owner.
    printf '%s\0' bez.setup.preimage.v1 "$(id -u)" "$candidate_digest" \
      "$was_installed" "$was_xray" "$was_web" "$was_tray" "$was_python_web" "$was_old_autoheal" "$was_global" \
      "$runtime_kind" "$runtime_value" || return 1
    for path in "${"$"}{paths[@]}"; do
      backup="$stage/file-$index"
      kind=absent; evidence=""
      if [[ -L "$backup" ]]; then
        kind=link; evidence="$(/usr/bin/readlink "$backup")" || return 1
      elif [[ -f "$backup" ]]; then
        kind=file; evidence="$(setup_digest "$backup")" || return 1
      fi
      printf '%s\0' "$kind" "$evidence" "$path" || return 1
      index=$((index + 1))
    done
  }
  install -m 700 "$source" "$stage/candidate" || { rm -rf "$stage"; return 1; }
  # Publish a complete record before the first managed file (the CLI) changes.
  if ! (umask 077; setup_preimage > "$stage/.preimage-v1") ||
     ! mv -f "$stage/.preimage-v1" "$stage/preimage-v1"; then
    rm -rf "$stage"
    return 1
  fi
  setup_restore() {
    local code="$?" failed=0 index=0 path
    if (( code != 0 )); then
      if (( ! was_installed )); then restore_proxies || failed=1; fi
      for path in "${"$"}{paths[@]}"; do
        if [[ -f "$stage/file-$index" || -L "$stage/file-$index" ]]; then
          if [[ "$path" == "$CLI_PATH" ]]; then
            # Restore the executable with a same-filesystem atomic rename.
            if cp -pPR "$stage/file-$index" "$stage/restore-cli"; then
              mv -f "$stage/restore-cli" "$CLI_PATH" || failed=1
            else failed=1; fi
          else
            cp -p "$stage/file-$index" "$path" || failed=1
          fi
        else
          rm -f "$path" || failed=1
        fi
        index=$((index + 1))
      done
      for path in "$LABEL" "$WEB_LABEL" "$TRAY_LABEL"; do
        launchctl bootout "$LAUNCH_DOMAIN/$path" >/dev/null 2>&1 || true
      done
      if [[ -e "$HOME/Library/Application Support/BezCanary/STOP.json" || -L "$HOME/Library/Application Support/BezCanary/STOP.json" ]]; then
        echo "bez: watchdog stopped setup; files restored, connection remains off; backups retained in $stage" >&2
        return "$code"
      fi
      if (( was_xray )); then launchctl bootstrap "$LAUNCH_DOMAIN" "$PLIST_PATH" || failed=1; fi
      if (( was_web )); then launchctl bootstrap "$LAUNCH_DOMAIN" "$WEB_PLIST_PATH" || failed=1; fi
      if (( was_tray )); then launchctl bootstrap "$LAUNCH_DOMAIN" "$TRAY_PLIST_PATH" || failed=1; fi
      # Setup migrates these old control jobs out of LaunchAgents. Do not
      # start a job that was absent before setup or kick one that never stopped.
      if (( was_python_web && ! failed )); then
        launchctl print "$LAUNCH_DOMAIN/$WEB_PYTHON_LABEL" >/dev/null 2>&1 ||
          launchctl bootstrap "$LAUNCH_DOMAIN" "$WEB_OLD_PYTHON_PLIST_PATH" || failed=1
      fi
      if (( was_old_autoheal && ! failed )); then
        launchctl print "$LAUNCH_DOMAIN/$WEB_OLD_AUTOHEAL_LABEL" >/dev/null 2>&1 ||
          launchctl bootstrap "$LAUNCH_DOMAIN" "$WEB_OLD_AUTOHEAL_PLIST_PATH" || failed=1
      fi
      # launchd bootstrap returns before the restored desktop is ready.
      # Use the same read-only readiness checks as normal startup; keep backups
      # if a prior agent cannot recover or the watchdog stops this attempt.
      if (( was_web && ! failed )); then wait_web || failed=1; fi
      if (( was_tray && ! failed )); then wait_tray || failed=1; fi
      if (( was_xray && ! failed )); then wait_proxy || failed=1; fi
      if (( was_global && ! failed )); then
        read_ports && apply_proxies || failed=1
      fi
      if [[ -e "$HOME/Library/Application Support/BezCanary/STOP.json" || -L "$HOME/Library/Application Support/BezCanary/STOP.json" ]]; then failed=1; fi
      if (( failed )); then
        echo "bez: setup rollback failed; previous files retained in $stage" >&2
        return "$code"
      fi
      echo "bez: setup failed; previous client and settings restored" >&2
    fi
    # The independent lease owns the preimage even if the foreground command
    # returns successfully. Until explicitly committed, timeout may replay it.
    if [[ "${"$"}{BEZ_SETUP_REQUIRE_WATCHDOG:-0}" == 1 ]]; then return 0; fi
    rm -rf "$stage"
  }
  export BEZ_SETUP_RECOVERY_NONCE="${"$"}{stage##*/}"
  BEZ_SETUP_PREIMAGE_SHA="$(setup_digest "$stage/preimage-v1")" || { rm -rf "$stage"; return 1; }
  export BEZ_SETUP_PREIMAGE_SHA
  if [[ "${"$"}{BEZ_SETUP_RECOVERY_ANNOUNCE:-0}" == 1 ]]; then
    printf 'bez.setup-preimage.v1 %s %s\n' "$BEZ_SETUP_RECOVERY_NONCE" "$BEZ_SETUP_PREIMAGE_SHA" >&2
  fi
  if [[ "${"$"}{BEZ_SETUP_REQUIRE_WATCHDOG:-0}" == 1 ]]; then
    local lease_dir="${"$"}{BEZ_SETUP_WATCHDOG_DIR:-}" supervisor expected_supervisor bound
    supervisor="$lease_dir/watchdog"
    expected_supervisor="${"$"}{BEZ_SETUP_WATCHDOG_SHA256:-}"
    if [[ "$lease_dir" != /* || ! -x "$supervisor" || -L "$supervisor" ||
          ! "$expected_supervisor" =~ ^[0-9a-f]{64}$ ||
          "$(setup_digest "$supervisor")" != "$expected_supervisor" ]]; then
      echo "bez: guarded setup requires the exact enrolled watchdog" >&2
      return 1
    fi
    (umask 077; printf '%s' '${macosSetupRecoveryPython}' > "$stage/setup-replay.py") ||
      { echo "bez: could not retain the reviewed setup recovery entrypoint" >&2; return 1; }
    bound="$("$supervisor" bind-setup --dir "$lease_dir" --token-file "$lease_dir/lease.key" \
      --nonce "$BEZ_SETUP_RECOVERY_NONCE" --preimage-sha "$BEZ_SETUP_PREIMAGE_SHA" --candidate "$source" \
      --network-witness "${"$"}{BEZ_SETUP_REQUIRE_NETWORK_WITNESS:-0}")" ||
      { echo "bez: watchdog refused the setup preimage; client unchanged" >&2; return 1; }
    [[ "$bound" == "setup-bound:$BEZ_SETUP_RECOVERY_NONCE:$BEZ_SETUP_PREIMAGE_SHA" ]] ||
      { echo "bez: watchdog did not acknowledge the exact setup preimage; client unchanged" >&2; return 1; }
  fi
  # A refused replacement cannot authorize rolling unrelated files back.
  setup_replace_managed "$stage/candidate" "$CLI_PATH" || return 1
  trap setup_restore EXIT
  trap 'exit 1' HUP INT TERM
  # The child inherits the same runtime lock. Existing configuration mode and
  # Local/Global/off choice are preserved by update; fresh installs use Global.
  if (( was_installed )); then
    BEZ_RUST_ADAPTER=1 BEZ_SETUP_APPLY=1 BEZ_SETUP_STAGED_CLI="$source" "$CLI_PATH" update || return 1
  else
    BEZ_RUST_ADAPTER=1 BEZ_SETUP_APPLY=1 BEZ_SETUP_STAGED_CLI="$source" BEZ_ONLINE_BOOTSTRAP=0 "$CLI_PATH" install || return 1
  fi
  activate_native_cli || return 1
  echo "bez: setup complete"
)
`;
