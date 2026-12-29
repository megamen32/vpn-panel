"""Seed the native server's schema only in a disposable cluster."""
import json
import os
from pathlib import Path
import subprocess


def setup_panel():
    root = Path(os.environ['PGSYSCONFDIR'])
    assert 'pg_virtualenv.' in str(root)
    psql = ['psql', '-XAtq', '-v', 'ON_ERROR_STOP=1']
    assert 'regress' in subprocess.check_output(psql + ['-c', 'show cluster_name'], text=True)
    src = Path(__file__).resolve().parents[1] / 'src'
    subprocess.run(psql + ['-f', src / 'startup.sql', '-f', src / 'endpoint_scope_audit.sql'], check=True)
    infra = root / 'infra.json'
    infra.write_text(json.dumps(dict(vpsRegistry=[], macosIpByHost={},
        app=dict(certificateZone='example.com'),
        networkMap=dict(publicDnsHost='dns.example.com', publicDnsAddress='192.0.2.17'), catalog=dict(
        retiredEndpointIds=[], endpointOrder=[], macosDirectEndpointOrder=[],
        macosRelayFallbackOrder=[], subscriptionEndpointOrder=[]))))
    os.environ['VPN_PANEL_INFRA_CONFIG'] = str(infra)


CLIENT_ID = '00000000-0000-4000-8000-000000000001'


def setup_engine(sql):
    setup_panel()
    sql(f"""
    insert into accounts(role,login,display_name,password_hash) values
        ('admin','fixture','Fixture','none'),('user','other','Other','none');
    insert into sessions(id,account_id,expires_at) select role,id,now()+interval '1 hour' from accounts;
    insert into vpn_clients(account_id,enabled,xray_uuid) values (1,true,'{CLIENT_ID}'),(2,false,gen_random_uuid());
    insert into endpoints(id,label,kind,address,port,profile_id) values
        ('de-direct','DE','vless','de.invalid',443,'de-direct');
    insert into client_profiles values (1,'de-direct'),(2,'de-direct');
    """)
