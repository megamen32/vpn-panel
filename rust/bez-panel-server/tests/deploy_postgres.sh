#!/bin/bash
# Run after building bez-panel-server with subscription-pg-sqlx.
set -euo pipefail
cd "$(dirname "$0")/../../.."
export BEZ_PANEL_BIN="$(realpath "${1:-rust/bez-panel-server/target/debug/bez-panel-server}")"
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
mkdir -p "$root"/{bin,scripts,vpn-testing,data,deploy/{vpn2/xray,vusa/xray,server-88/xray,server-44/sing-box}}
cp scripts/deploy-all.sh "$root/scripts/"
cp deploy/server-88/telegram-transparent-lane.json "$root/deploy/server-88/"
cp rust/bez-panel-server/src/xray_generate/parity.json "$root/"
cd "$root"
for cmd in sudo ssh scp curl npm node tsx; do ln -s /bin/false "bin/$cmd"; done
umask 077
python3 - <<'PY'
import json
def write(name,obj):
    with open(name,'w') as f: json.dump(obj,f)
cfg=json.load(open('parity.json'))[6]['secure']
cfg['defaults']['flow']='xtls-rprx-vision'
cfg['server_configs']['regional-relays']=dict(relay_uuid='fixture',fi_address='192.0.2.44',fi_relay_uuid='fixture',
    fi_public_key='fixture',fi_short_id='0123',fi_tcp_dialer_socks_port=14220)
full=dict(id='full-de-relay',kind='vless-reality',address='192.0.2.1',port=443,enabled=True,
          public_key='fixture',short_id='0123',sni='qa.example',exit_vps_id='vpn2-example-com')
cfg['nodes']=[full,dict(full,id='us-cdn2',kind='vless-ws'),dict(full,id='de-grpc',kind='vless-grpc')]
cfg['vps_list']=[]
write('secure',cfg)
write('infra',{'catalog':{'retiredEndpointIds':[]},'networkMap':{'serverAddress':'10.77.0.11','standbyEdgeAddress':'10.77.0.40'},'regionalRelays':{'address':'192.0.2.17','names':{'smart-us-relay':'smart-us.runet.example.com'}},'vpsRegistry':[{'id':'vpn2','domain':'vpn2.example.com'},{'id':'vusa','domain':'vusa.example.com','cdn2Host':'us-cdn2.example.net'}]})
write('vpn-testing/test-plan.json',{})
write('policy',{'rules':[dict(id='a',text='qa.example.org',match='exact',through=['vpn2'],conditions=['internalDns'])]})
write('data/service-catalog-active-projection.json',dict(schemaVersion=1,sourceCatalogRevision='fixture',activePublicDnsEdgeId='edge',domains=[dict(serviceId='qa',match='suffix',domain='qa.example.org',lan=dict(kind='proxy',targetId='us',balancerTag='us-auto'))]))
write('deploy/server-88/xray/config.json',dict(inbounds=[dict(port=p) for p in (3127,3128,1080,1081)]+[dict(tag="in-lan-smart-http"),dict(tag="in-lan-smart-tls")],outbounds=[dict(tag='de-grpc')],observatory=dict(subjectSelector=[]),routing=dict(balancers=[dict(tag='proxy')],rules=[dict(inboundTag=['in-http-us']),dict(inboundTag=['in-lan-smart-http','in-lan-smart-tls'],balancerTag='proxy')])))
PY
env -i HOME="$root" PATH="/usr/bin:/bin" TMPDIR="$root" BEZ_PANEL_BIN="$BEZ_PANEL_BIN" pg_virtualenv -t bash -eu <<'SH'
psql -X -q -v ON_ERROR_STOP=1 <<'SQL'
create table accounts(id int,login text,role text,enabled boolean,expires_at timestamptz);
create table vpn_clients(id int,account_id int,enabled boolean,xray_uuid uuid);
create table client_profiles(client_id int,endpoint_id text);
create table endpoints(id text,label text,enabled boolean,sort_order int,kind text,address text,port int,config jsonb);
insert into accounts values(1,'haos-smart-edge-router','user',true,null);
insert into vpn_clients values(1,1,true,'00000000-0000-4000-8000-000000000001');
insert into client_profiles values(1,'full-de-relay');
insert into endpoints values
('full-de-relay','DE',true,1,'vless-reality','192.0.2.1',443,'{"public_key":"fixture","short_id":"0123","sni":"qa.example","exit_vps_id":"vpn2-example-com"}'),
('us-cdn2','US',true,2,'vless-ws','192.0.2.2',443,'{"query":{"type":"ws"}}');
SQL
export PATH="$PWD/bin:$PATH" VPN_PANEL_INFRA_CONFIG="$PWD/infra" VPN_PANEL_SECURE_CONFIG="$PWD/secure" VPN_PANEL_SMART_DNS_POLICY="$PWD/policy"
export DATABASE_URL="postgresql://$PGUSER@localhost:$PGPORT/$PGDATABASE" VPN2_PROXY_PASSWORD=fixture
"$BEZ_PANEL_BIN" render-deploy router-domains | grep -Fx qa.example.org
bash scripts/deploy-all.sh --dry-run vpn2 || { cat logs/deploy/gen.err; exit 1; }
"$BEZ_PANEL_BIN" render-deploy lan44 > lan44.json
python3 - <<'PY'
import json
edge=json.load(open('lan44.json'))
out={o['tag']:o for o in edge['outbounds']}
assert out['to-fi-reality']['streamSettings']['sockopt']['dialerProxy']=='to-fi-ssh-dialer'
assert out['to-fi-ssh-dialer']['settings']['servers'][0]['port']==14220
assert edge['routing']['rules'][0]['balancerTag']=='telegram-auto'
assert [i['listen'] for i in edge['inbounds']]==['10.77.0.40','10.77.0.40','0.0.0.0']
def cfg(name): return json.load(open('deploy/'+name+'/config.json'))
assert len(json.load(open('vpn-testing/test-plan.json'))['endpointCatalog'])==4
assert cfg('vpn2/xray')['inbounds'][-1]['tag']=='auth-socks'
assert cfg('vusa/xray')['inbounds']
lan=cfg('server-88/xray')
assert lan['routing']['balancers'][-1]['selector']==['to-us-cdn2']
assert lan['routing']['rules'][-2]['domain']==['domain:qa.example.org']
assert cfg('server-44/sing-box')['outbounds'][-2]['outbounds']==['full-de-relay']
PY
psql -X -q -c 'delete from client_profiles'
if "$BEZ_PANEL_BIN" render-deploy server44 > rejected; then exit 1; fi
test ! -s rejected
SH
