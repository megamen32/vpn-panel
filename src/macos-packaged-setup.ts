/** User setup entrypoint used by the generic desktop application. */
export const macosPackagedSetupShell = String.raw`setup_bez() (
  need_macos
  [[ "$(id -u)" -ne 0 ]] || die "run Bez setup as your macOS user"
  local source="${"$"}{BEZ_SETUP_STAGED_CLI:-}" stage was_installed=0 was_xray=0 was_web=0 was_tray=0 was_global=0
  [[ -n "$source" && "$source" == "$0" && -f "$source" && ! -L "$source" ]] || die "setup requires its downloaded candidate"
  [[ "$(stat -f '%u' "$source")" == "$(id -u)" ]] || die "setup candidate belongs to a different user"
  /bin/bash -n "$source" || die "invalid setup candidate"
  [[ -z "$CLI_LATEST_VERSION" || "$CLI_VERSION" == "$CLI_LATEST_VERSION" ]] || die "installer version mismatch"
  installed && was_installed=1
  loaded && was_xray=1
  web_loaded && was_web=1
  tray_loaded && was_tray=1
  if [[ -e "$PROXY_STATE" ]] && system_proxy_active; then was_global=1; fi
  mkdir -p "$CLI_DIR" "$APP_DIR"
  stage="$(mktemp -d "$CLI_DIR/.bez-setup.XXXXXXXX")" || return 1
  chmod 700 "$stage"
  local paths=("$CLI_PATH" "$BASE_CONFIG_PATH" "$CONFIG_PATH" "$STATE_PATH" "$PORT_STATE" "$PROXY_STATE" "$APP_DIR/service-proxies.plist" "$XRAY_BIN"
    "$WEB_UI_PATH" "$APP_DIR/network-services" "$APP_DIR/network-services.swift" "$TRAY_BIN" "$TRAY_SOURCE"
    "$PLIST_PATH" "$WEB_PLIST_PATH" "$TRAY_PLIST_PATH" "$APP_DIR/auto-route-cache.json" "$APP_DIR/native-client.json"
    "$GEO_DIR/geoip.dat" "$GEO_DIR/geosite.dat" "$APP_DIR/geo-stamp")
  local index=0 path
  for path in "${"$"}{paths[@]}"; do
    if [[ -e "$path" ]]; then
      cp -p "$path" "$stage/file-$index" || { rm -rf "$stage"; return 1; }
    fi
    index=$((index + 1))
  done
  setup_restore() {
    local code="$?" failed=0 index=0 path
    if (( code != 0 )); then
      if (( ! was_installed )); then restore_proxies || failed=1; fi
      for path in "${"$"}{paths[@]}"; do
        if [[ -f "$stage/file-$index" ]]; then
          if [[ "$path" == "$CLI_PATH" ]]; then
            # Restore the executable with a same-filesystem atomic rename.
            if cp -p "$stage/file-$index" "$stage/restore-cli"; then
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
    rm -rf "$stage"
  }
  trap setup_restore EXIT
  trap 'exit 1' HUP INT TERM
  install -m 700 "$source" "$stage/candidate" || return 1
  mv -f "$stage/candidate" "$CLI_PATH" || return 1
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
