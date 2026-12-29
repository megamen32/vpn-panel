#!/usr/bin/env bash
# Run from rust/bez-panel-server. Only the test process sees the fake ssh.
set -euo pipefail
export CARGO_PROFILE_TEST_DEBUG=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0
cli=$(realpath "${CARGO_TARGET_DIR:-target}/debug/bez-panel-server")
cargo build --locked -j2 --features subscription-pg-sqlx --bin bez-panel-server
bin=$(cargo test --locked -j2 --features subscription-pg-sqlx --bin bez-panel-server --no-run --message-format=json |
  python3 -c 'import json,sys
for o in map(json.loads,sys.stdin):
 if o.get("executable"): print(o["executable"])
 if o.get("reason")=="compiler-message": print(o["message"]["rendered"],file=sys.stderr)')
pg=$(pg_config --bindir)
tmp=$(mktemp -d)
trap '"$pg/pg_ctl" -D "$tmp/db" -m immediate stop >/dev/null 2>&1 || true; rm -rf "$tmp"' EXIT
cd "$tmp"
"$pg/initdb" -D db -U fixture -A trust --no-locale -E UTF8 >/dev/null
"$pg/pg_ctl" -D db -l pg.log -o "-h '' -k $tmp" -w start >/dev/null
"$pg/psql" -X -h "$tmp" -U fixture -d postgres -v ON_ERROR_STOP=1 <<'SQL'
CREATE TABLE accounts(id bigint,login text,role text,enabled boolean);
CREATE TABLE sessions(id text,account_id bigint,expires_at timestamptz);
INSERT INTO accounts VALUES (1,'tester','admin',true),(2,'ordinary','user',true);
INSERT INTO sessions VALUES ('fixture',1,now()+interval '10 minutes'),('ordinary',2,now()+interval '10 minutes');
SQL
cat >ssh <<'SH'
#!/bin/sh
set -eu
[ "$5" = fixture.invalid ] || exit 1
echo "$6" >>calls
if [ -f offline ]; then echo offline >&2; exit 1; fi
case "$6" in
 *"zapret start "*) touch running;;
 *==SERVICE==*) state=stopped; if [ -f running ]; then state=running; fi; printf '==SERVICE==\n%s\n==PID==\n==NFT==\n==CONFIG==\nIPSET_HOOK=/fixture/edge.hook\n==END==\n' "$state";;
 "cat /opt/zapret/config"*) echo IPSET_HOOK=/fixture/edge.hook;;
 "cat '/fixture/edge.hook'"*) echo 'cat "$DIR/edge.lst"'; echo 'cat "$DIR/resolved.lst"';;
 "ls -1 "*) echo resolve.sh;;
 "cat '/fixture/resolve.sh'"*) echo 'OUTPUT="$DIR/resolved.lst"';;
 "cat '/fixture/resolved.lst'"*) echo 192.0.2.3;;
 "sh '/fixture/resolve.sh'") if [ -f fail ]; then echo failed >&2; exit 1; fi;;
 "umask "*desync-domains*) cat >uploaded;;
 "sh -s -- "*) cat >/dev/null; echo example.test 192.0.2.3;;
 *) cat >/dev/null;;
esac
SH
chmod 700 ssh
echo '{"smartEdgePresets":{"test":{"publicIp":"192.0.2.1"}},"vpsRegistry":[{"id":"test","label":"Test","sshHost":"test.invalid"}]}' >infra
echo '{"services":[{"id":"demo","label":"Example","domains":["example.test"]}]}' >catalog.json
fixture() {
env -i PATH="$tmp:/usr/bin:/bin" DESYNC_TEST_SOCKET="$tmp" VPN_PANEL_ROUTER_HOST=fixture.invalid \
 VPN_PANEL_INFRA_CONFIG=infra VPN_PANEL_SECURE_CONFIG=missing.json VPN_PANEL_RESTRICTED_SERVICES_CATALOG=catalog.json \
 VPN_PANEL_SMART_DNS_POLICY=policy.json "$@"
}
refresh() { fixture "$cli" refresh-router-desync-list; }
refresh
touch fail
if refresh; then exit 1; fi
python3 - <<'PY'
import json
rows = list(map(json.loads, open('logs/router-desync/actions.log')))
assert [r['ok'] for r in rows] == [True, False]
assert all(r['actor']=='system:router-desync-refresh' and r['action']=='refresh-list' for r in rows)
job = json.load(open('data/router-desync-job.json'))
assert job['running'] is False and job['ok'] is False
PY
echo '{"running":true}' >data/router-desync-job.json
mv calls previous
if refresh; then exit 1; fi
test ! -e calls
grep -Fx '{"running":true}' data/router-desync-job.json
rm -r data logs fail previous uploaded
fixture "$bin" --ignored router_desync::tests::disposable_http --nocapture
