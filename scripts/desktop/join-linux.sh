#!/bin/sh
# Installs BezVPN for the person who runs it and signs in with the invitation,
# when it was given with one. Nothing here needs the password of the administrator.
set -eu
link='__LINK__'
packages='__PACKAGES__'
# The whole script is one function: a broken download runs nothing.
main() {
  [ "$(id -u)" != 0 ] || { echo 'BezVPN: выполните эту команду без sudo, от своего имени.' >&2; exit 1; }
  case $(uname -m) in
    x86_64) platform=linux-x64 ;;
    aarch64 | arm64) platform=linux-arm64 ;;
    *) echo "BezVPN: нет сборки для процессора $(uname -m)." >&2; exit 1 ;;
  esac
  folder=$(mktemp -d)
  trap 'rm -rf "$folder"' EXIT
  echo 'BezVPN: скачиваю…'
  curl --fail --location --silent --show-error --proto '=https' --output "$folder/client.tar.gz" "$packages/$platform" || {
    echo 'BezVPN: не удалось скачать. Проверьте интернет и повторите команду.' >&2; exit 1; }
  tar -xzf "$folder/client.tar.gz" -C "$folder"
  "$folder"/BezVPN-*/setup ${link:+"$link"}
}
main
