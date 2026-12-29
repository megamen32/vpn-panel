#!/bin/bash
# An installed Linux client takes a new version by itself, in a network where
# the site with the versions is closed, and never takes a wrong one.
# Protects: only a signed list and exactly its files are installed, a version
# that does not work is taken back whole, an older one is never taken, and the
# person's connection survives all of it. A broken download goes on. The administrator's part follows by
# itself without a password, and takes nothing that is not signed.
# Usage (root, on a disposable computer):
#   xray=PATH test-linux-update.sh BUILD_DIR USER    (BUILD_DIR of build-test-update.sh)
set -euo pipefail
export LC_ALL=C.UTF-8
build=$(realpath "$1") user=$2 uid=$(id -u "$2")
. "$(dirname "$0")/fixtures/linux-computer.sh"
platform=$(< "$build/platform")

# Lays a folder with the files of a version out as a public release.
latest=$work/releases/megamen32/vpn-panel/releases/latest/download
publish() { # KEY VERSION COMMIT FOLDER
  rm -rf "$work/pack"; "$build/sign" pack-for-test "$build/$1.key" "$2" "$3" "$platform" "$4" "$work/pack" > /dev/null || fail "pack"
  mkdir -p "$latest" "$latest/../../download/v$2"
  cp "$work/pack/$platform/release.json" "$latest/$platform.json"; cp "$work/pack/$platform/release.sig" "$latest/$platform.sig"
  cp "$work/pack/files/"* "$latest/../../download/v$2/"
}
commit() { printf "$1%.0s" {1..40}; }
bezvpn() { person bezvpn "$@"; }
installed() { bezvpn runtime identity --json | python3 -I -c 'import json, sys; print(json.load(sys.stdin)["version"])'; }
engine() { inside sha256sum "$home/.local/share/bezvpn/bin/xray" | cut -d' ' -f1; }
works() { [[ $(at_home curl --silent --max-time 4 --proxy http://127.0.0.1:10809 http://blocked.example/) == site\ * ]]; }
page_version() { [[ $(at_home curl --silent --max-time 5 http://127.0.0.1:28110/api/v1/state) == *"\"sourceCommit\":\"$1\""* ]]; }
refused() { # WHAT REASON
  local answer; answer=$(bezvpn upgrade 2>&1) && fail "taken: $1"
  echo "$1: ${answer##*$'\n'}"
  [[ $answer == *"$2"* ]] || fail "$1: the reason is not told: $answer"
  [[ $(installed) == 0.9.1 && $(engine) == "$first" ]] || fail "$1: something was replaced"
  within 5 works || fail "$1: the connection is lost"
  [[ ! -e $work/disk/${home#/}/up/.local/share/bezvpn/bin/before-update ]] || fail "$1: an unfinished update is left"
}

say "An old version is installed and connected"
the_world
the_home_lies
boot
person mkdir /tmp/package
person tar --extract --gzip --directory /tmp/package < "$(echo "$build"/BezVPN-*.tar.gz)"
person sh -c "/tmp/package/*/setup 'vless://$id@server.example:4430?type=tcp&security=none&encryption=none#Home'" || fail "setup"
# The usual mode, Smart, leads only the chosen sites through the VPN.
person bezvpn profile all > /dev/null || fail "all sites through the VPN"
person systemctl --user stop bezvpn-update.timer 2>/dev/null || true
bezvpn connection local --unverified || fail "the client does not connect"
within 5 works || fail "the proxy does not work"
first=$(engine)
[[ $(installed) == 0.9.1 ]] || fail "the old version is not the old one"

say "Wrong versions"
refused "nothing is published" "не удалось узнать о новой версии"
publish stranger 0.9.2 "$(commit 2)" "$build/new"
refused "a stranger's version" "не подписано BezVPN"
publish release 0.9.2 "$(commit 2)" "$build/new"
file=$(sha256sum "$build/new/bezvpn" | cut -d' ' -f1)
printf X | dd conv=notrunc status=none of="$latest/../../download/v0.9.2/$file"
refused "a file that is not the signed one" "bez не скачался: он не тот, что подписан"
cp "$build/new/bezvpn" "$latest/../../download/v0.9.2/$file"
cp -r "$build/new" "$work/lame"
printf '#!/bin/sh\nexit 1\n' > "$work/lame/xray"
publish release 0.9.2 "$(commit 2)" "$work/lame"
refused "an engine that does not start" ""
printf '#!/bin/sh\n[ "$1" = version ]\n' > "$work/lame/xray"
publish release 0.9.2 "$(commit 2)" "$work/lame"
refused "an engine that starts and does not work" ""

say "The right version, by itself"
# An early build called its program otherwise, and the command leads there.
person sh -c 'command=$HOME/.local/bin/bezvpn; ln -sfn "$(dirname "$(readlink "$command")")/bez" "$command"'
publish release 0.9.2 "$(commit 2)" "$build/new"
# Every connection to the place with the versions breaks once, as on a bad line.
touch "$work/breaks"
person systemctl --user start bezvpn-update.service || fail "the update does not start"
within 40 page_version "$(commit 2)" || fail "the new version did not come: $(bezvpn auto-update status)"
grep -q "^[1-9]" "$work/continued" || fail "a broken download starts from the beginning"
rm "$work/breaks"
[[ $(installed) == 0.9.2 && $(engine) == "$(sha256sum "$build/new/xray" | cut -d' ' -f1)" ]] || fail "not everything is new"
within 10 works || fail "the connection is lost after the update"
within 10 person sh -c '"$HOME/.local/bin/bezvpn" version' || fail "the command of an early build does not lead to the new program"
within 10 test ! -e "$work/disk/${home#/}/up/.local/lib/bezvpn/downloads" || fail "the downloaded files are left"

say "The administrator's part, without a password"
allow=/etc/sudoers.d/password-is-entered programs=/usr/local/lib/bezvpn
part() { inside sha256sum "$programs/$1" | cut -d' ' -f1; }
is_from() { [[ $(part tunnel) == "$(sha256sum "$1/bezvpn-engine" | cut -d' ' -f1)" && $(part xray) == "$(sha256sum "${2:-$1/xray}" | cut -d' ' -f1)" ]]; }
clean_part() { [[ $(inside ls "$programs" | sort | xargs) == "protocol tunnel xray" ]]; }
# As if it was allowed long ago, by the old version.
inside sh -c "echo '$user ALL=(root) NOPASSWD: ALL' > $allow"
person sudo -n "$build/old/bezvpn-engine" tunnel install "$xray" || fail "the installation of the part"
inside rm "$allow"
bezvpn connection vpn --unverified || fail "the full VPN does not come up"
opens blocked.example site || fail "the blocked site does not open in the full VPN"
is_from "$build/old" "$xray" || fail "the old part is not the old one"
rights=$(inside cat "/etc/sudoers.d/zz-bezvpn-$uid")
offer() { # WHAT REASON: gives /tmp/offer to the administrator's part
  local answer; answer=$(printf /tmp/offer | person sudo -n "$programs/tunnel" tunnel update 2>&1) && fail "the administrator's part took: $1"
  echo "$1: $answer"
  [[ $answer == *"$2"* ]] || fail "$1: the reason is not told: $answer"
  is_from "$build/old" "$xray" && clean_part && opens blocked.example site || fail "$1: something was replaced"
}
lay() { # FOLDER: what `publish` has just signed, with the programs of FOLDER
  person sh -c 'rm -rf /tmp/offer; mkdir /tmp/offer'
  for name in release.json release.sig; do person sh -c "cat > /tmp/offer/$name" < "$work/pack/$platform/$name"; done
  for name in bezvpn-engine xray; do person sh -c "cat > /tmp/offer/$name" < "$1/$name"; done
}
offer "nothing at all" "не читается"
publish stranger 0.9.2 "$(commit 2)" "$build/new"; lay "$build/new"
offer "a stranger's version" "не подписано BezVPN"
publish release 0.9.0 "$(commit 3)" "$build/new"; lay "$build/new"
offer "an older version" "старше установленной"
publish release 0.9.2 "$(commit 2)" "$build/new"; lay "$build/new"
person sh -c 'echo >> /tmp/offer/bezvpn-engine'
offer "a program that is not the signed one" "не тот, что подписан"
lay "$build/new"; person sh -c 'cd /tmp/offer && mv xray other && ln -s other xray'
offer "a link instead of a file" "не читается"
person sh -c 'cd /tmp/offer && rm bezvpn-engine && mkfifo bezvpn-engine'
offer "a pipe that never ends" "не читается"
cp "$build/new/bezvpn-engine" "$work/lame/"
publish release 0.9.2 "$(commit 2)" "$work/lame"; lay "$work/lame"
offer "a tunnel that starts and does not work" "прежняя возвращена"
if person sudo -n true 2>/dev/null; then fail "the client got more rights than it needs"; fi
publish release 0.9.2 "$(commit 2)" "$build/new"
# A version before 1.6 had sing-box here and no Xray. Its own update has just
# brought the new program, which goes on with what it finds.
inside sh -c "cat > $programs/sing-box && chmod 755 $programs/sing-box && rm $programs/xray" < "$build/new/sing-box"
inside systemctl restart bezvpn-tunnel.service
within 15 opens blocked.example site || fail "the full VPN does not work with what an earlier version has left"
bezvpn upgrade || fail "the administrator's part does not follow"
is_from "$build/new" && clean_part || fail "the administrator's part is not the new one: $(inside ls -l "$programs")"
opens blocked.example site || fail "the full VPN is lost after the update"
[[ $(inside readlink "/proc/$(inside systemctl show --property MainPID --value bezvpn-tunnel.service)/exe") == "$programs/tunnel" ]] || fail "the old program still runs"
[[ $(inside cat "/etc/sudoers.d/zz-bezvpn-$uid") == "$rights" ]] || fail "the rights changed"
bezvpn connection local --unverified; opens blocked.example router || fail "the tunnel stays after leaving the mode"

say "Nothing older, and a damaged engine is repaired"
publish release 0.9.1 "$(commit 1)" "$build/new"
[[ $(bezvpn upgrade) == *"актуальная"* && $(installed) == 0.9.2 ]] || fail "an older version is taken"
publish release 0.9.2 "$(commit 2)" "$build/new"
[[ $(bezvpn upgrade) == *"актуальная"* ]] || fail "the same version is taken again"
person sh -c 'cd ~/.local/share/bezvpn/bin && cp xray other && echo damaged >> other && mv other xray'
bezvpn upgrade > /dev/null || fail "the engine is not repaired"
[[ $(engine) == "$(sha256sum "$build/new/xray" | cut -d' ' -f1)" ]] || fail "the damaged engine stays"
within 10 works || fail "the connection is lost after the repair"
say "Everything passed"
