#!/bin/sh
pid=/var/run/bezvpn.pid
case "$1" in
  start)
    start-stop-daemon -S -b -m -p "$pid" -x /bin/sh -- -c \
      'while :; do /opt/bezvpn/bez-keeper run >>/tmp/bez-gateway.log 2>&1; sleep 3; done' ;;
  stop)
    [ -f "$pid" ] && kill "$(cat "$pid")" 2>/dev/null
    rm -f "$pid"
    # The installer is the same program under its own name and must survive this.
    killall bez-keeper 2>/dev/null
    sleep 1
    killall xray 2>/dev/null
    sleep 1
    exit 0 ;;
  restart) "$0" stop; "$0" start ;;
  *) exit 2 ;;
esac
