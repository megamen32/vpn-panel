#!/bin/bash
# An installed Mac client takes a new version by itself, together with its
# system part, and never takes a wrong one. The first of them comes over the
# published 1.4.4, as people have it.
# Protects: one package over 1.4.4 is enough and keeps everything, after it nobody
# is asked for a password again, only a signed list and exactly its files are
# installed, an older version is never taken, a version whose system part does not
# work is taken back whole, and the account, the settings and the connection
# survive.
# Usage: test-macos-update.sh BUILD_DIR   (BUILD_DIR of build-macos-test-update.sh)
# Needs sudo without a password and node.
set -euo pipefail
export LC_ALL=en_US.UTF-8
build=$(cd "$1" && pwd)
. "$(dirname "$0")/fixtures/mac-computer.sh"
platform=$(< "$build/platform") first=$(< "$build/commit") second=$(printf '2%.0s' {1..40})
helper=/Library/PrivilegedHelperTools/com.bezrabotnyi.bezvpn
# The site gives what this name leads to.
releases=$work/releases

sum() { shasum -a 256 "$1" | cut -d' ' -f1; }
publish() { # KEY VERSION COMMIT FOLDER
  pack=$(mktemp -d "$work/pack.XXXXXX")
  "$build/sign" pack-for-test "$build/$1.key" "$2" "$3" "$platform" "$4" "$pack" >/dev/null || fail "pack"
  ln -sfn "$pack" "$releases"
}
installed() { "$bez" runtime identity --json | grep -o '"sourceCommit":"[0-9a-f]*"' | cut -d'"' -f4; }
package_is() { grep -q "$1" "$system/runtime/runtime-manifest.json"; }
page_is() { page /api/v1/state | grep -q "\"sourceCommit\":\"$1\""; }
tidy() { [[ ! -e $system/runtime-next && ! -e $system/runtime-before && ! -e $system/renewal-unfinished && ! -e $state/administrator-update ]]; }
settings() { (cd "$state" && shasum -a 256 state endpoint native-client.json); }
refused() { # WHAT REASON
  local answer
  if answer=$(trap - ERR; "$bez" upgrade 2>&1); then fail "taken: $1"; fi
  echo "$1: $answer"
  [[ $answer == *"$2"* ]] || fail "$1: the reason is not told"
  [[ $(installed) == "$first" ]] && package_is "$first" && tidy || fail "$1: something was replaced"
  soon 10 through_proxy || fail "$1: the connection is lost"
}
offer() { # WHAT REASON FOLDER: past the client, straight to the system part
  local answer
  if answer=$(trap - ERR; printf '%s' "$3" | sudo -k -n "$helper" renew 2>&1); then fail "the system part took: $1"; fi
  echo "$1: $answer"
  [[ $answer == *"$2"* ]] || fail "$1: the reason is not told"
  package_is "$first" && tidy || fail "$1: the system part was replaced"
}
lay() { # FOLDER: what `publish` has just signed, as the client gives it
  given=$(mktemp -d "$work/offer.XXXXXX")
  cp "$releases/$platform/release.json" "$releases/$platform/release.sig" "$given/"
  find "$1" -type f -maxdepth 1 -exec cp {} "$given/" \;
}

# REMOVE_AFTER(2027-06-30): keep the real 1.5.x reader in the update test.
if [[ -f $build/next-commit ]]; then
  second=$(< "$build/next-commit")
  version=$(< "$build/next-version")
  say "Install the client built from v1.5.2"
  start_site "$build/old.pkg" "$releases"
  downloaded="$work/BezVPN-$code.pkg"
  cp "$build/old.pkg" "$downloaded"
  install_package "$downloaded"
  soon 30 page_is "$first" || fail "the page of 1.5.2 does not answer"
  [[ $(installed) == "$first" ]] && package_is "$first" || fail "this is not 1.5.2"
  grep -Fq "$token" "$state/native-client.json" || fail "1.5.2 did not sign in"
  "$bez" connection local --unverified || fail "1.5.2 did not connect"
  soon 20 through_proxy || fail "1.5.2 proxy does not connect"
  before=$(settings)

  say "1.5.2 rolls back a signed update whose system setup fails"
  cp -R "$build/new" "$work/lame-1.5"
  printf '#!/bin/bash\nexit 1\n' > "$work/lame-1.5/bezvpn-setup"
  publish release "$version" "$second" "$work/lame-1.5"
  refused "a broken signed 1.5.2 migration" "прежняя возвращена"
  sudo -k -n "$helper" check || fail "the 1.5.2 system part was not restored"
  [[ $(settings) == "$before" ]] || fail "rollback changed the account or settings"

  say "1.5.2 takes the signed $version update without installing another package"
  publish release "$version" "$second" "$build/new"
  grep -Fq '"sing-box"' "$releases/$platform/release.json" || fail "the signed 1.5.x compatibility component was dropped"
  "$bez" auto-update now || fail "the update did not start"
  updated() { page_is "$second" && package_is "$second" && tidy && [[ ! -e $state/auto-update-request ]]; }
  soon 240 updated || fail "the update did not finish: $("$bez" auto-update status 2>&1)"
  [[ $(installed) == "$second" ]] || fail "the client programs were not updated"
  sudo -k -n "$helper" check || fail "the renewed system part does not work"
  [[ $(settings) == "$before" ]] || fail "the account or settings changed"
  soon 20 through_proxy || fail "the proxy was lost during the update"
  say "Everything passed"
  exit 0
fi

say "1.4.4, as it was published"
start_site "$build/old.pkg" "$releases"
case $platform in
  macos-arm64) given=fb51bf42c65d988c87ebaa0a3274c708a6669bbe7ac351000473aa187da0bbae ;;
  macos-x64) given=1f55429ec73e52d4ec6d819bdefcdd78bd6c099a53af2463d59ba99a9a2035f0 ;;
esac
earlier=$work/earlier.pkg
curl -q --silent --show-error --fail --location --retry 3 --output "$earlier" "https://github.com/megamen32/vpn-panel/releases/download/v1.4.4/Bez-1.4.4-$platform.pkg"
[[ $(sum "$earlier") == "$given" ]] || fail "this is not the published 1.4.4"
install_package "$earlier"
# Its window asked for the login, and the last steps after that were these.
mkdir -p "$state/bin"; chmod 700 "$state"
cp "$system/runtime/xray" "$state/bin/"
from_site() { curl -q --silent --show-error --fail --header "Authorization: Bearer $token" --output "$2" "https://$host/api/user/$1"; }
from_site client-geo/geoip.dat "$state/bin/geoip.dat"; from_site client-geo/geosite.dat "$state/bin/geosite.dat"
printf 'mode=all\n' > "$state/state"; printf 'mode=http\n' > "$state/proxy-mode"
printf 'auto-balanced\n' > "$state/endpoint"; printf 'socks=10808\nhttp=10809\n' > "$state/ports"
printf 'enabled=0\n' > "$state/auto-update"
printf '{"schema":"bez.native.client.v1","baseUrl":"https://%s","configToken":"%s","version":"1.4.4"}' "$host" "$token" > "$state/native-client.json"
from_site 'client-xray-config?mode=all' "$state/config.json"
cp "$state/config.json" "$state/config-base.json"; chmod 600 "$state"/*.json
"$system/runtime/bez" runtime bootstrap "$system/runtime" || fail "1.4.4 does not set itself up"
soon 30 page / || fail "the page of 1.4.4 does not answer"
[[ $(page /api/v1/state) == *1ab74457f6a24ae40752fe5f4e89ea87deed71a1* ]] || fail "this page is not the one of 1.4.4"
kept() { (cd "$state" && cat state endpoint && grep -o '"configToken":"[^"]*"' native-client.json); }
before=$(kept)
# Its own service for names, with a program that needs no settings.
names=com.bezrabotnyi.bez-smart-dns
sudo tee "/Library/LaunchDaemons/$names.plist" >/dev/null <<END
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>Label</key><string>$names</string><key>RunAtLoad</key><true/>
<key>ProgramArguments</key><array><string>/bin/sleep</string><string>100000</string></array></dict></plist>
END
sudo launchctl bootstrap system "/Library/LaunchDaemons/$names.plist"
sudo launchctl print "system/$names" >/dev/null || fail "the service of 1.4.4 does not run"

say "One package makes it this version and keeps everything"
mkdir -p "$HOME/Downloads"
# From the site, but not by a personal link: the account is already here.
cp "$build/old.pkg" "$HOME/Downloads/BezVPN.pkg"
install_package "$HOME/Downloads/BezVPN.pkg"
soon 30 page_is "$first" || fail "the page is not the one of this version"
[[ $(kept) == "$before" ]] || fail "the package changed the settings: $before -> $(kept)"
[[ ! -e /Applications/Bez.app && -x /Applications/BezVPN.app/Contents/MacOS/BezVPN ]] || fail "the application of 1.4.4 stays"
if [[ -n $(sudo find "$system" \( -iname '*python*' -o -name '*network-control*' -o -name 'smart-dns-preferences*' -o -path '*/runtime/bez' -o -path '*/runtime/bez-*' \) -print) ]]; then fail "a program of 1.4.4 stays"; fi
earlier_services() { launchctl list | grep -E 'com\.bezrabotnyi\.bez-(web|tray|auto-update)$' || ls "$HOME/Library/LaunchAgents" | grep -E '^com\.bezrabotnyi\.bez-(web|tray|auto-update)\.plist$'; }
no_earlier_services() { ! earlier_services > /dev/null; }
names=com.bezrabotnyi.bezvpn-smart-dns
sudo launchctl print "system/$names" | grep -q 'state = running' || fail "the service for names stopped with its earlier name"
if sudo ls /Library/LaunchDaemons /Library/PrivilegedHelperTools /private/etc/sudoers.d | grep -E '^(com\.bezrabotnyi\.bez([.-].*)?|zz-bez-vpn)$'; then fail "a system part of 1.4.4 stays"; fi
sudo launchctl bootout "system/$names"; sudo rm "/Library/LaunchDaemons/$names.plist"
soon 20 no_earlier_services || fail "a service of 1.4.4 stays: $(earlier_services)"
"$bez" auto-update off || fail "auto-update off"
"$bez" connection local --unverified || fail "the client does not connect"
soon 40 through_proxy || fail "no page opens through the client"
[[ $(installed) == "$first" ]] && package_is "$first" || fail "the old version is not the old one"
before=$(settings)
sudo grep -F "$helper renewal-check, $helper renew" /private/etc/sudoers.d/zz-bezvpn >/dev/null || fail "no right to renew"

launchctl list | grep -qE 'com\.bezrabotnyi\.bez$' && fail "the engine has the service of 1.4.4"

say "Wrong versions"
publish stranger 99.0.0 "$second" "$build/new"
refused "a stranger's version" "не подписано BezVPN"
lay "$build/new"; offer "a stranger's version" "не подписано BezVPN" "$given"
publish release 99.0.0 "$second" "$build/new"
tr '#' '%' < "$build/new/bezvpn-setup" > "$releases/files/$(sum "$build/new/bezvpn-setup")"
refused "a system file that is not the signed one" "не тот, что подписан"
lay "$build/new"; echo 'touch /tmp/taken-over' >> "$given/bezvpn-setup"
offer "a system file that is not the signed one" "не тот, что подписан" "$given"
lay "$build/new"; ln -sf /etc/master.passwd "$given/xray"
offer "a link instead of a file" "не читается" "$given"
offer "nothing at all" "не читается" "$work/nothing"
publish release 0.9.0 "$(printf '3%.0s' {1..40})" "$build/new"
"$bez" upgrade || true
[[ $(installed) == "$first" ]] && package_is "$first" || fail "an older version is taken"
lay "$build/new"; offer "an older version" "старше установленной" "$given"
# Leave a valid old recovery journal and an executable tripwire at the legacy
# launchd path. A transient invocation (including a version check) is a failure.
legacy="$system/sing-box"
legacy_hit="$work/legacy-invoked"
legacy_label=com.bezrabotnyi.bezvpn-tunnel
printf '#!/bin/sh\ntouch "%s"\nexit 99\n' "$legacy_hit" > "$work/legacy"
sudo install -o root -g wheel -m 755 "$work/legacy" "$legacy"
journal="$system/native-fallback-pending.json"
node -e 'console.log(JSON.stringify({
  schema: "bez.native-fallback.pending.v1", ownerUid: Number(process.argv[1]),
  removing: false, wasRunning: true,
  beforeConfig: {inbounds:[{type:"tun",tag:"tun-in"}],
    outbounds:[{type:"socks",tag:"bez-xray",server:"127.0.0.1",server_port:28108}]},
  beforePlist: {Label:process.argv[2], RunAtLoad:true,
    ProgramArguments:[process.argv[3],"run","-c",process.argv[4]]}
}))' "$(id -u)" "$legacy_label" "$legacy" "$system/vpn-tun.json" > "$work/legacy-journal"
sudo install -o root -g wheel -m 600 "$work/legacy-journal" "$journal"
assert_no_legacy_launch() {
  [[ ! -e $legacy_hit ]] || fail "$1 invoked sing-box"
  if sudo launchctl print "system/$legacy_label" >/dev/null 2>&1; then
    fail "$1 registered the legacy VPN"
  fi
  say "$1: no sing-box invocation"
}
cp -R "$build/new" "$work/lame"
printf '#!/bin/bash\necho "nothing works" >&2\nexit 1\n' > "$work/lame/bezvpn-setup"
publish release 99.0.0 "$second" "$work/lame"
refused "a system part that does not settle in" "прежняя возвращена"
sudo -k -n "$helper" check || fail "the old system part does not work any more"
assert_no_legacy_launch "Rollback to the Xray baseline"

say "A client that does not start takes the system part back"
cp -R "$build/new" "$work/no-tray"
printf '#!/bin/bash\nexit 1\n' > "$work/no-tray/bezvpn-tray"
publish release 99.0.0 "$second" "$work/no-tray"
if "$bez" upgrade; then fail "taken: a client that does not start"; fi
[[ $(installed) == "$first" ]] && package_is "$first" && tidy || fail "one half of the bad version is left"
sudo -k -n "$helper" check || fail "the old system part does not work any more"
assert_no_legacy_launch "Rollback to the Xray baseline"
soon 20 through_proxy || fail "the connection is lost"
if sudo -k -n "$helper" renewal-back; then fail "a way back without an update"; fi

say "The old helper command cannot replay a running legacy preimage"
sudo install -o root -g wheel -m 600 "$work/legacy-journal" "$journal"
if sudo -k -n "$helper" vpn-on; then fail "the old VPN command was accepted"; fi
sudo test ! -e "$journal" || fail "the old recovery journal was not cleared"
assert_no_legacy_launch "Legacy recovery"

say "The right version, by itself"
publish release 99.0.0 "$second" "$build/new"
# As 1.4 left it: only the old command.
commands=$HOME/.local/bin
ln -sfn "$(readlink "$commands/bezvpn")" "$commands/bez"; rm "$commands/bezvpn"; bez=$commands/bez
"$bez" auto-update on || fail "auto-update on"
soon 180 page_is "$second" || fail "the new version did not come: $("$bez" auto-update status 2>&1)"
[[ $(installed) == "$second" ]] || fail "the programs are not the new ones"
# The page answers before the update is over: the tray has to show itself too,
# and only then the earlier system part goes.
settled() { package_is "$second" && tidy; }
soon 90 settled || fail "the system part is not the new one"
for file in "$build/new"/*; do
  name=$(basename "$file")
  # Only in the list, for clients before 1.6.0.
  [[ $name != sing-box ]] || continue
  [[ $(sum "$file") == "$(sum "$system/runtime/$name")" ]] || fail "the system part has another $name"
done
[[ -z $(find "$system/runtime" \( ! -user root -o -perm -020 -o -perm -002 \) -print) ]] || fail "somebody else may change the system part"
sudo -k -n "$helper" check || fail "the new system part does not work"
soon 20 through_proxy || fail "the connection is lost after the update"
soon 10 "$commands/bezvpn" version || fail "an older installation has no new command"
[[ $(settings) == "$before" ]] || fail "the settings changed"
/Applications/BezVPN.app/Contents/MacOS/BezVPN || fail "the application does not open the new version"
[[ $("$bez" upgrade) == *"актуальная"* ]] || fail "the same version is taken again"
assert_no_legacy_launch "Signed update"

say "An update that was cut off is done again"
sudo touch "$system/renewal-unfinished"
"$bez" upgrade || fail "the system part is not repaired"
package_is "$second" && tidy || fail "something unfinished is left"
assert_no_legacy_launch "Interrupted update repair"

say "Everything passed"
