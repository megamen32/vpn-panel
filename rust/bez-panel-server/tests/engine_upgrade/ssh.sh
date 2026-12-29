#!/bin/sh
# Model a remote filesystem and unit without evaluating any supplied command.
set -eu
cd "${0%/*}"
for cmd do :; done
printf '%s\n' "$cmd" >>commands
test ! -f offline || exit 255
mode=normal
if test -f mode; then read -r mode <mode; fi
fail() { echo "$1" >&2; exit 1; }
case "$cmd" in *sing-box*) engine='sing-box version';; *) engine=Xray;; esac
case "$cmd" in
  'for binary'*) case "$cmd" in *sing-box*) echo /usr/bin/sing-box;; *) echo /usr/bin/xray;; esac ;;
  'systemctl show '*|'systemctl is-active '*)
    if test "$mode" = probe-fail && test -f running && test -f installed; then fail 'post-start probe failed'; fi
    if test -f running; then echo active; else echo inactive; fi ;;
  'systemctl stop '*) /bin/rm -f running ;;
  'systemctl start '*)
    if test -f installed; then
      : >running
      case "$mode" in
        start-fail|restore-fail|restart-fail) fail 'start failed after launch' ;;
        died) /bin/rm -f running ;;
      esac
    else
      test "$mode" != restart-fail || fail 'restart failed'
      : >running
    fi ;;
  'test -r '*xray*) echo yes ;;
  'test -r '*) echo no ;;
  'cp -a '*bak_update_*)
    case "$cmd" in *"&& cmp -s "*) ;; *) fail 'unchecked copy' ;; esac
    case "$cmd" in
      'cp -a "'*'.bak_update_'*'" "'*'.restore_'*)
        test ! -f running || fail 'restore while running'
        test -f backup || fail 'missing backup'
        test "$mode" != restore-fail || fail 'restore failed'
        /bin/rm -f installed ;;
      *)
        if test "$mode" = partial; then : >partial; fail 'short backup'; fi
        : >backup ;;
    esac ;;
  'install -m '*)
    test ! -f running || fail 'install while running'
    : >installed ;;
  *'run -test'*)
    echo 'Configuration OK'
    test "$mode" != invalid || fail 'invalid config' ;;
  *' version 2>'*)
    case "$cmd" in
      *'/tmp/'*)
        case "$mode" in
          wrong) echo "$engine 2.0.1"; exit 0 ;;
          other) echo 'sing-box version 2.0.0'; exit 0 ;;
          broken) echo "$engine 2.0.0"; fail 'bad candidate' ;;
          overlap)
            : >waiting
            n=0
            while test ! -f release; do
              n=$((n+1))
              test "$n" -lt 250 || fail 'fixture timeout'
              /bin/sleep .02
            done ;;
        esac
        echo "$engine 2.0.0" ;;
      *)
        if test -f installed; then
          case "$mode" in
            mismatch) echo "$engine 2.0.1" ;;
            read-fail) fail 'version failed' ;;
            *) echo "$engine 2.0.0" ;;
          esac
        else echo "$engine 1.0.0"; fi ;;
    esac ;;
  'rm -rf '*) test "$mode" != cleanup || fail 'cleanup failed' ;;
  'mkdir '*|'curl '*|'unzip '*|'tar '*) ;;
  *) fail "unexpected command $cmd" ;;
esac
