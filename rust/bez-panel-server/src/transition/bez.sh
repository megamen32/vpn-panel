#!/bin/bash
# The way from the clients before 1.5.0 to BezVPN for the Mac. Those clients
# take this file for their own next version and start it with `update`, and the
# command from the account page starts it too. It installs the package of the
# current version and gives it the account; the settings stay where they are.
# REMOVE_AFTER(2027-12-31): together with the last client of 1.3 and 1.4.
CLI_VERSION="__BEZ_VERSION__"
BASE_URL='__BEZ_SITE__'
CONFIG_TOKEN='__BEZ_PERSONAL_TOKEN__'
STATE="$HOME/Library/Application Support/BezVPN"
CLIENT="/Library/Application Support/BezVPN/runtime/bezvpn"
COMMAND="$HOME/.local/bin/bezvpn"
NAME="BezVPN $CLI_VERSION"

die() { echo "bez: $*" >&2; exit 1; }
is_new() { [[ -x "$1" ]] && "$1" runtime identity --json 2>/dev/null | grep -q "\"version\":\"$CLI_VERSION\""; }
new_client() { is_new "$CLIENT"; }
# The package is for the whole Mac, this part is for the person: their settings,
# their services, their command. The installer does it too, unless it was hindered.
finish_for_person() { is_new "$COMMAND" || "$CLIENT" setup || die "$NAME установлен, но не настроился: откройте BezVPN из папки «Программы»"; }
# The earlier client holds its lock until this script ends, and the installer
# would wait for it in vain. Letting go here lets go for that client too.
let_go() {
  local lock="${BEZ_RUNTIME_LOCK_FD:-}"
  [[ "$lock" =~ ^[0-9]+$ && "$lock" -gt 2 ]] || return 0
  /usr/bin/perl -e 'open(my $lock, "+<&=", $ARGV[0]) or exit 1; flock($lock, 8) or exit 1' "$lock" || return 0
  eval "exec $lock>&-"
  unset BEZ_RUNTIME_LOCK_FD
}
# The earlier client looks for updates every quarter of an hour. Nobody waits for
# a window then, so it asks once a day and only with a button to refuse.
may_ask() {
  [[ "${XPC_SERVICE_NAME:-}" == *auto-update* ]] || return 0
  local asked="$STATE/package-asked"
  [[ -z "$(find "$asked" -mtime -1 2>/dev/null)" ]] || return 1
  mkdir -p "$STATE" && touch "$asked"
  /usr/bin/osascript -e 'on run argv' \
    -e 'display dialog item 1 of argv with title "BezVPN" buttons {"Позже", "Обновить"} default button 2 cancel button 1 giving up after 600' \
    -e 'if gave up of the result then error number -128' -e 'end run' \
    "Вышла новая версия, $NAME. Один раз понадобится пароль от этого Mac, дальше BezVPN будет обновляться сам. Вход и настройки сохранятся." >/dev/null 2>&1
}
administrator_installs() {
  if /usr/bin/sudo -n true 2>/dev/null; then
    /usr/bin/sudo -n /usr/sbin/installer -pkg "$1" -target /
  elif [[ -t 1 && -r /dev/tty ]]; then
    echo "bez: для установки нужен пароль от этого Mac"
    /usr/bin/sudo /usr/sbin/installer -pkg "$1" -target / < /dev/tty
  else
    /usr/bin/osascript -e 'on run argv' \
      -e 'do shell script "/usr/sbin/installer -pkg " & quoted form of item 1 of argv & " -target / 2>&1" with prompt "BezVPN хочет установить новую версию. Это нужно один раз." with administrator privileges' \
      -e 'end run' "$1"
  fi
}
# The new client reads the account from here; one that is there already stays.
keep_account() {
  local account="$STATE/native-client.json"
  [[ ! -s "$account" ]] || return 0
  (
    umask 077
    mkdir -p "$STATE"
    printf '{"schema":"bez.native.client.v1","baseUrl":"%s","configToken":"%s","version":"%s"}\n' \
      "$BASE_URL" "$CONFIG_TOKEN" "$CLI_VERSION" > "$account.new"
    mv "$account.new" "$account"
  )
}
upgrade_bez() {
  local platform=macos-x64 package
  let_go
  new_client && { finish_for_person; echo "bez: $NAME уже установлен"; return 0; }
  [[ "$(/usr/sbin/sysctl -n hw.optional.arm64 2>/dev/null)" != 1 ]] || platform=macos-arm64
  may_ask || die "новую версию отложили до завтра"
  folder="$(mktemp -d)" || die "нет места для файла"
  # Read at the very end, so `folder` belongs to the whole script.
  trap 'rm -rf "$folder"' EXIT
  package="$folder/BezVPN-$CLI_VERSION-$platform.pkg"
  echo "bez: скачиваю $NAME"
  /usr/bin/curl -q --proto '=https' -fsSL --retry 2 --connect-timeout 10 --max-time 900 \
    -o "$package" "$BASE_URL/install/bez-package/$platform" || die "не удалось скачать $NAME, прежняя версия осталась"
  [[ "$(head -c 4 "$package")" == 'xar!' ]] || die "вместо установщика пришло что-то другое, прежняя версия осталась"
  keep_account || die "не удалось сохранить вход, прежняя версия осталась"
  administrator_installs "$package" || die "$NAME не установился, прежняя версия осталась"
  new_client || die "$NAME не запускается"
  finish_for_person
  "$CLIENT" update || echo "bez: список серверов обновится позже"
  echo "bez: $NAME установлен, дальше он обновляется сам"
}
main() {
  set -euo pipefail
  [[ "$(uname -s)" == Darwin ]] || die "это установка для Mac"
  [[ "$(id -u)" != 0 ]] || die "запустите без sudo"
  case "${1:-update}" in
    install|bootstrap-install|update|setup) upgrade_bez ;;
    upgrade) upgrade_bez ;;
    version) echo "$CLI_VERSION" ;;
    *) if new_client; then "$CLIENT" "$@"; else die "сначала обновите: bez upgrade"; fi ;;
  esac
}
# Read whole before it starts: the package puts another file in this place.
main "$@"; exit
