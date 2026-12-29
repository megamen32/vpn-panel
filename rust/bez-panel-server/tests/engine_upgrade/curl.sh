#!/bin/sh
set -eu
test "$4" = vpn-panel
case "$5" in
  'https://api.github.com/repos/XTLS/Xray-core/releases?per_page=20'|'https://api.github.com/repos/SagerNet/sing-box/releases?per_page=20')
    echo '[{"tag_name":"v2.0.0","assets":[]}]' ;;
  *) exit 1 ;;
esac
