/** A canary stop is cleared only by the independent manual recovery command. */
export const macosCanaryActivationCheck = String.raw`  if [[ -e "$HOME/Library/Application Support/BezCanary/STOP.json" || -L "$HOME/Library/Application Support/BezCanary/STOP.json" ]]; then
    echo "bez: подключение остановлено защитой проверки; сначала восстановите управление через watchdog" >&2
    return 76
  fi`;

export const macosCanaryLatchShell = String.raw`bez_canary_command_allowed() {
  [[ -e "$HOME/Library/Application Support/BezCanary/STOP.json" || -L "$HOME/Library/Application Support/BezCanary/STOP.json" ]] || return 0
  case "${"$"}{1:-help}:${"$"}{2:-}" in
    version:*|--version:*|status:*|logs:*|help:*|setup-recover:*|off:*|unproxy:*|vpn:off|vpn:status|hosts:off|auto-update:off|auto-update:status) return 0 ;;
  esac
  echo "bez: подключение остановлено защитой проверки; сначала восстановите управление через watchdog" >&2
  return 76
}
bez_canary_command_allowed "$@" || exit "$?"
`;
