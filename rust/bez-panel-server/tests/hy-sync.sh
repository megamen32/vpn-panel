#!/bin/bash
set -euo pipefail
binary=$(realpath "$1")
grep -Fxq 'ExecStart=/usr/local/lib/vpn-panel/bez-hy-sync --apply' ../../deploy/server-100/systemd/vpn-hysteria2-sync.service
# Run from rust/bez-panel-server with the subscription-pg-sqlx binary.
export PATH="$(pg_config --bindir):/usr/bin:/bin"
unset BASH_ENV PGSERVICE PGHOSTADDR
work=$(mktemp -d)
cd "$work"
export PGHOST="$work" PGDATABASE=postgres PGUSER="$(id -un)" PGPORT=5432
trap 'pg_ctl -D db -m immediate stop >/dev/null && rm -rf "$work"' EXIT
initdb -D db -A trust --no-locale -E UTF8 >/dev/null
pg_ctl -D db -o "-k $work -h ''" -l pg.log start >/dev/null
export DATABASE_URL="postgresql:///postgres?host=$work"
psql -Xq -v ON_ERROR_STOP=1 <<'SQL'
create table accounts(id int, enabled boolean);
create table vpn_clients(account_id int, enabled boolean, xray_uuid uuid);
insert into accounts values(1,true),(2,false);
insert into vpn_clients select a,e,lpad(i::text,32,'0')::uuid
from (values(1,true,2),(1,true,1),(1,true,1),(2,true,3),(1,false,4)) t(a,e,i);
SQL
mkdir deploy bin fi us
cat >deploy/vpn-fleet.json <<'JSON'
{"_canonical":{},"finland":{"domain":"fi.invalid","ssh":"fi","sshOptions":[],"transport":{"port":"24444"}},"vusa":{"domain":"us.invalid","ssh":"us","sshOptions":["-o","HostName=192.0.2.9","-o","HostKeyAlias=us.invalid","-o","ConnectTimeout=15"]}}
JSON
cat >bin/ssh <<'SH'
#!/bin/bash
set -eu
[[ -z ${DATABASE_URL:-} && $* != *00000000-* ]]
case "${@: -2:1}" in
 fi) [[ "$*" != *ProxyCommand* && "$*" == *StrictHostKeyChecking=yes* ]]; cd fi;;
 us)
   [[ "$*" == *"HostName=192.0.2.9 -o HostKeyAlias=us.invalid"* ]]
   [[ "$*" == *"ConnectTimeout=15 -o ConnectTimeout=5 "* ]]
   cd us;;
 *) exit 2;;
esac
if test -f timeout; then
    echo "fixture-private: Connection timed out during banner exchange" >&2
    exit 255
fi
mkdir -p etc/systemd/system
# Execute the actual remote adapter, redirecting its absolute paths locally.
cmd=${!#}
cmd=${cmd//\/etc\//.\/etc\/}
cmd=${cmd//\/usr\/local\/bin\/xray/xray}
exec /bin/sh -c "$cmd"
SH
cat >bin/systemctl <<'SH'
#!/bin/sh
echo "$*" >>calls
if [ "$1" = restart ] && [ -f fail ]; then rm fail; exit 1; fi
SH
cat >bin/xray <<'SH'
#!/bin/sh
test "$1 $2 $3" = "run -test -config" && test ! -f reject && jq -e '.inbounds[0].protocol=="hysteria"' "$4"
SH
chmod +x bin/*
export PATH="$work/bin:$PATH"
"$binary" --host=finland | grep 'UDP24444, 2 enabled'
test ! -e fi/calls
if "$binary" --host=missing --apply; then exit 1; fi
"$binary" --apply
cfg=etc/vpn-panel/hysteria2.json
unit=etc/systemd/system/vpn-hysteria2.service
jq -e '.outbounds[0].settings.domainStrategy=="UseIPv4" and .inbounds[0].port==24444 and ([.inbounds[0].settings.users[].auth|.[-1:]]==["1","2"])' fi/$cfg
jq -e '.log.loglevel=="none" and .inbounds[0].port==24443' us/$cfg
test "$(stat -c %a fi/$cfg)" = 600
"$binary" --apply | grep 'finland: unchanged'
test "$(grep -c restart fi/calls)" = 1
cp fi/$cfg before
echo old >fi/$unit
touch us/timeout
if "$binary" --apply --host=vusa >result 2>&1; then exit 1; fi
grep -Fxq 'vusa: SSH timeout' result
if grep -q fixture-private result; then exit 1; fi
rm us/timeout
touch fi/reject
if "$binary" --apply --host=finland >result 2>&1; then exit 1; fi
grep -Fxq 'finland: candidate validation failed' result
test ! -e fi/etc/vpn-panel/hysteria2.candidate.json
grep -qx old fi/$unit
rm fi/reject
psql -Xq -c 'update vpn_clients set enabled=false where xray_uuid::text like $$%2$$'
touch fi/fail
if "$binary" --apply; then exit 1; fi
cmp before fi/$cfg
cmp before fi/etc/vpn-panel/hysteria2.backup-*.json
grep -qx old fi/$unit
test "$(grep -c restart fi/calls)" = 3
jq -e '.inbounds[0].settings.users|length==1' us/$cfg
psql -Xq -c 'truncate vpn_clients'
if "$binary" --apply; then exit 1; fi
echo 'Hysteria fixture passed'
