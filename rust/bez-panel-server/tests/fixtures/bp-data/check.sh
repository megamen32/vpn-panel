#!/bin/bash
set -euo pipefail
bin=$(realpath "$1")
export PATH=/usr/lib/postgresql/18/bin:/usr/bin:/bin
umask 077
dir=$(mktemp -d "${TMPDIR:?}/pg.XXXXXXXX")
cd "$dir"
initdb -D db -A trust --no-locale -E UTF8 >/dev/null
trap 'pg_ctl -D db -m immediate stop >/dev/null && rm -rf "$dir"' EXIT
pg_ctl -D db -l log -o "-k $dir -c listen_addresses=''" start >/dev/null
export DATABASE_URL="postgresql:///postgres?host=$dir" VPN_PANEL_ADMIN_PASSWORD=secret-fixture
export VPN_PANEL_INFRA_CONFIG=$dir/infra VPN_PANEL_SECURE_CONFIG=$dir/secure
echo '{"catalog":{"endpointOrder":["de-z"],"retiredEndpointIds":[]}}' >infra
echo '{"server_configs":{"de":{}},"nodes":[{"id":"de-z","address":"example.invalid","port":443}]}' >secure
echo '{"inbounds":[{"settings":{"clients":[{"email":"A@B","id":"11111111-1111-4111-8111-111111111111"},{"email":"A@B","id":"22222222-2222-4222-8222-222222222222"}]}}]}' >clients
mkdir -p bench-results vpn-testing/results
echo '{"node":"android","results":[{"endpoint":"de-z","sites":[{"label":"ok"}]}]}' >bench-results/a.json
echo '{"host":"mac","endpoints":[{"id":"de-z","error":"secret-fixture"}]}' >vpn-testing/results/b.json
run() { env PATH=/nonexistent "$bin" "$@" >>output 2>&1; }
for i in 1 2; do
    run migrate
    run import:xray clients
    run import:test-history
done
sed 's/11111111/33333333/;s/22222222/secret-fixture/' clients >bad
if run import:xray bad; then exit 1; fi
echo 'secret-fixture' >bench-results/bad.json
run import:test-history
grep -q '"errors":1' output
if grep -Eq 'secret-fixture|11111111|scrypt|postgresql:' output; then exit 1; fi
psql -h "$dir" -d postgres -XAt -v ON_ERROR_STOP=1 <<'SQL' | grep -x t
select (select count(*) from accounts where password_hash like 'scrypt$%')=3
 and (select count(*) from accounts where login in ('a-b','a-b-02'))=2
 and (select count(distinct token) from subscription_tokens)=2
 and (select count(*) from client_profiles)=2
 and (select count(*) from vpn_test_events)=7
 and (select count(*) from vpn_test_runs)=2
 and exists(select from vpn_test_runs where status='passed' and wire_method='4g')
 and exists(select from vpn_test_runs where status='error' and host_role='mac');
SQL
