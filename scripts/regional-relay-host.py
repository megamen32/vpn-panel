#!/usr/bin/env python3
"""Deploy public regional relays to an authorized LAN host; secrets never enter Git.

--stage uses a temporary QA identity, verifies real proxied HTTPS, then installs
exactly the original client set before the host may receive production traffic.
--apply updates a previously staged host using the current canonical private config.
This tool does not change ingress, DNS, router rules or the LAN Smart Edge.
"""
from __future__ import annotations
import argparse, base64, concurrent.futures, copy, hashlib, io, ipaddress, json, os
from pathlib import Path
import shlex, socket, subprocess, tarfile, tempfile, time, uuid

IMAGE = 'teddysun/xray@sha256:5ced88b51b157890fbadeb5dc6d70f157f5d577cd5d93ec09b30d14b86b07fde'
NAME = 'vpn-public-regional-relays'
LABEL = 'com.bezrabotnyi.owner=vpn-panel-public-regional-relays'
NODES = {
 'server-44': {'ssh':'vpnuser@10.77.0.40', 'port':22, 'ip':'10.77.0.40', 'api_dir':'/var/lib/vpn-public-regional-relays/api',
               'dir':'/var/lib/vpn-public-regional-relays', 'mount':'/var/lib/vpn-public-regional-relays', 'sudo':True},
 'haos': {'ssh':'root@10.77.0.12', 'port':2228, 'ip':'10.77.0.12',
          'image':'sha256:14cbb611b74984c2a3994022498b1dd9f50caf05516bea709c877636c08c7d0d',
          'dir':'/share/vpn-public-regional-relays', 'mount':'/mnt/data/supervisor/share/vpn-public-regional-relays', 'sudo':False},
}
ROUTES = {'smart-de-relay':23445,'full-de-relay':23444,'smart-us-relay':23447,'full-us-relay':23446,'fi-helsinki-relay':23448}
SNI = {'smart-de-relay':'smart-de.runet.example.com','full-de-relay':'full-de.runet.example.com',
       'smart-us-relay':'smart-us.runet.example.com','full-us-relay':'full-us.runet.example.com','fi-helsinki-relay':'fi.runet.example.com'}

def run(args: list[str], data: bytes | None=None, timeout: int=30) -> bytes:
    r=subprocess.run(args,input=data,capture_output=True,timeout=timeout)
    if r.returncode:
        # Commands contain paths/addresses, never credential values. Avoid dumping
        # daemon configuration errors that might echo secret-bearing input.
        raise RuntimeError(f'{args[0]} failed ({r.returncode}); stderr tail: '+r.stderr.decode(errors='replace')[-900:])
    return r.stdout

def remote(node: dict, command: str, data: bytes | None=None, timeout: int=30) -> bytes:
    prefix='sudo -n ' if node['sudo'] else ''
    return run(['ssh','-o','BatchMode=yes','-o','ConnectTimeout=5','-p',str(node['port']),node['ssh'],
                prefix+'sh -c '+shlex.quote('set -eu; '+command)],data,timeout)

def load_private(path: Path) -> bytes:
    return run(['sudo','-n','cat',str(path)])

# Exact generator-owned tags only. Unknown dependants must fail validation instead
# of silently losing their outbound when a new transport is added.
SMART_AIVPN_OUTBOUNDS = frozenset({
    'to-fi-aivpn', 'smart-us-socks-via-aivpn', 'smart-us-cdn2-via-aivpn',
    'smart-de-httpupgrade-via-aivpn', 'to-us-proxy5-auto',
})

def assert_no_smart_aivpn_dependencies(config: dict) -> None:
    removed = SMART_AIVPN_OUTBOUNDS

    def inspect(value, parent_key=''):
        if isinstance(value, list):
            for item in value:
                inspect(item, parent_key)
        elif isinstance(value, dict):
            for key, item in value.items():
                if key in ('outboundTag', 'balancerTag', 'dialerProxy', 'fallbackTag') or (key == 'tag' and parent_key == 'proxySettings'):
                    if isinstance(item, str) and item in removed:
                        raise ValueError('Host projection retains an AIVPN reference')
                if key in ('selector', 'subjectSelector') and isinstance(item, list):
                    if any(isinstance(prefix, str) and any(tag.startswith(prefix) for tag in SMART_AIVPN_OUTBOUNDS) for prefix in item):
                        raise ValueError('Host projection retains an AIVPN selector')
                inspect(item, key)
            if str(value.get('port')) in {'21080', '14220', '21180', '21182', '21184', '21186'}:
                address = str(value.get('address', value.get('server', value.get('host', '')))).lower().rstrip('.').strip('[]')
                loopback = address == 'localhost'
                try:
                    loopback = loopback or ipaddress.ip_address(address).is_loopback
                except ValueError:
                    pass
                if loopback:
                    if str(value.get('port')) == '21080':
                        raise ValueError('Host projection cannot use the server-100 loopback AIVPN proxy')
                    raise ValueError('Host projection cannot use server-100 loopback regional SOCKS dialers')

    inspect(config)

def project_smart_aivpn(config: dict) -> dict:
    """Project server-100-only Smart paths onto the unchanged same-country Full paths."""
    c = copy.deepcopy(config)
    routing = c.get('routing', {})
    outbounds = c.get('outbounds', [])
    enabled = any(o.get('tag') in SMART_AIVPN_OUTBOUNDS for o in outbounds)
    if enabled:
        rules = routing.get('rules', [])
        for smart, full in (('smart-de-relay', 'full-de-relay'), ('smart-us-relay', 'full-us-relay')):
            def throughput_probe(rule, inbound):
                return (rule.get('inboundTag') == [inbound] and rule.get('network') == 'tcp'
                        and rule.get('port') == '443' and rule.get('domain') == ['full:speed.cloudflare.com']
                        and not (set(rule) - {'type', 'inboundTag', 'network', 'port', 'domain', 'outboundTag', 'balancerTag'}))

            def terminal(rule, inbound):
                return (rule.get('inboundTag') == [inbound]
                        and rule.get('network') in ('tcp', 'udp', 'tcp,udp')
                        and not throughput_probe(rule, inbound))

            full_rules = [r for r in rules if terminal(r, full)]
            networks = [r['network'] for r in full_rules]
            if sorted(networks) not in (['tcp', 'udp'], ['tcp,udp']):
                raise ValueError('Host projection requires complete same-country Full terminal rules')
            if not any(terminal(r, smart) for r in rules):
                raise ValueError('Host projection requires Smart terminal rules')
            for rule in full_rules:
                if ('outboundTag' in rule) == ('balancerTag' in rule) or any(key in rule for key in ('ip', 'domain', 'port', 'source', 'sourcePort', 'user', 'protocol', 'attrs')):
                    raise ValueError('Host projection requires unconditional Full terminal rules')
            full_tcp = next(rule for rule in full_rules if 'tcp' in rule['network'].split(','))
            projected = []
            inserted = False
            for rule in rules:
                if throughput_probe(rule, smart):
                    scope = {k: v for k, v in rule.items() if k not in ('outboundTag', 'balancerTag')}
                    target = {k: full_tcp[k] for k in ('outboundTag', 'balancerTag') if k in full_tcp}
                    projected.append({**scope, **target})
                elif terminal(rule, smart):
                    if not inserted:
                        projected.extend({**copy.deepcopy(source), 'inboundTag': [smart]} for source in full_rules)
                        inserted = True
                else:
                    projected.append(rule)
            rules = projected
        routing['rules'] = rules
        c['outbounds'] = [o for o in outbounds if o.get('tag') not in SMART_AIVPN_OUTBOUNDS]
        observatory = c.get('observatory', {})
        if 'subjectSelector' in observatory:
            observatory['subjectSelector'] = [tag for tag in observatory['subjectSelector'] if tag not in SMART_AIVPN_OUTBOUNDS]
    assert_no_smart_aivpn_dependencies(c)
    return c

def prepare(config: dict, node: dict, qa_id: str | None=None) -> dict:
    c=project_smart_aivpn(config)
    assert {v['tag']:v['port'] for v in c['inbounds']}==ROUTES, 'Unexpected relay listeners'
    for inbound in c['inbounds']:
        assert inbound['protocol']=='vless' and inbound['streamSettings']['security']=='reality'
        inbound['listen']=node['ip']
        if qa_id:
            inbound['settings']['clients'].append({'id':qa_id,'flow':'xtls-rprx-vision','email':'qa-ingress-migration'})
    if node.get('api_dir'):
        # This socket lives inside a root-owned 0700 bind mount, not on TCP.
        assert not any(key in c for key in ('api','stats','policy')), 'Existing API policy requires explicit reconciliation'
        c['inbounds'].append({'tag':'pilot-api','listen':'/run/pilot-api/control.sock',
                              'protocol':'dokodemo-door','settings':{'address':'127.0.0.1'}})
        c['api']={'tag':'pilot-api','services':['HandlerService','RoutingService','StatsService']}
        c['stats']={}
        c['policy']={'levels':{'0':{'statsUserUplink':True,'statsUserDownlink':True}},
                     'system':{'statsInboundUplink':True,'statsInboundDownlink':True,
                               'statsOutboundUplink':True,'statsOutboundDownlink':True}}
        c['routing']['rules'].insert(0,{'type':'field','inboundTag':['pilot-api'],'outboundTag':'pilot-api'})
    c['log']={'loglevel':'warning'}
    return c

def bundle(config: dict, assets: dict[str,bytes]) -> tuple[str,bytes]:
    payload=json.dumps(config,separators=(',',':')).encode()
    digest=hashlib.sha256(payload+b''.join(assets[k] for k in sorted(assets))).hexdigest()[:20]
    out=io.BytesIO()
    with tarfile.open(fileobj=out,mode='w') as tar:
        for name,data in {'config.json':payload,**assets}.items():
            info=tarfile.TarInfo(name);info.size=len(data);info.mode=0o600
            tar.addfile(info,io.BytesIO(data))
    return digest,out.getvalue()

def install(node: dict, config: dict, assets: dict[str,bytes], allow_existing: bool=True) -> str:
    revision,archive=bundle(config,assets)
    folder=node['dir']+'/'+revision;mount=node['mount']+'/'+revision
    q=shlex.quote
    image=node.get('image',IMAGE)
    # No restart or archive rewrite when the accepted immutable revision is running.
    current=remote(node,f'docker inspect {NAME} --format '+q('{{.State.Running}} {{index .Config.Labels "com.bezrabotnyi.revision"}} {{index .Config.Labels "com.bezrabotnyi.owner"}}')+' 2>/dev/null || true').decode().strip()
    if current==f'true {revision} vpn-panel-public-regional-relays':return revision
    remote(node,'install -d -m 700 '+q(folder)+'; tar -xf - -C '+q(folder),archive)
    remote(node,'docker image inspect '+q(image)+' >/dev/null 2>&1 || docker pull '+q(IMAGE),timeout=110)
    mounts=f'-v {q(mount)}:/runtime:ro -e XRAY_LOCATION_ASSET=/runtime'
    if node.get('api_dir'):
        remote(node,'install -d -m 700 -o root -g root '+q(node['api_dir']))
        mounts += f' -v {q(node["api_dir"])}:/run/pilot-api'
    remote(node,f'docker run --rm --network none --read-only --cap-drop ALL {mounts} {q(image)} xray run -test -config /runtime/config.json')
    existing=remote(node,f'docker ps -a --filter name=^/{NAME}$ --format '+q('{{.Names}}')).decode().strip()
    if existing:
        if not allow_existing: raise RuntimeError('Existing runtime: QA stage must not replace production')
        owner=remote(node,f'docker inspect {NAME} --format '+q('{{index .Config.Labels "com.bezrabotnyi.owner"}}')).decode().strip()
        assert owner=='vpn-panel-public-regional-relays','Unowned container name collision'
    backup=NAME+'-rollback-'+str(int(time.time()))
    try:
        if existing:remote(node,f'docker stop -t 8 {NAME} >/dev/null; docker rename {NAME} {backup}')
        remote(node,f'docker run -d --name {NAME} --label {q(LABEL)} --label com.bezrabotnyi.revision={revision} '
               f'--restart unless-stopped --network host --read-only --cap-drop ALL --security-opt no-new-privileges:true '
               f'--memory 256m --pids-limit 128 --cpus 1.5 --log-driver local --log-opt max-size=5m --log-opt max-file=2 '
               f'{mounts} {q(image)} xray run -config /runtime/config.json')
        deadline=time.monotonic()+10
        while True:
            try:
                for port in ROUTES.values():
                    with socket.create_connection((node['ip'],port),timeout=1):pass
                break
            except OSError:
                if time.monotonic()>deadline:raise RuntimeError('Relay listener readiness failed')
                time.sleep(.2)
        if existing:remote(node,f'docker rm {backup} >/dev/null')
        remote(node,'printf %s '+q(revision)+' > '+q(node['dir']+'/current-revision'))
        return revision
    except BaseException:
        remote(node,f'docker rm -f {NAME} >/dev/null 2>&1 || true; '+
               (f'docker rename {backup} {NAME}; docker start {NAME} >/dev/null' if existing else 'true'))
        raise

def probe(config: dict, node: dict, qa_id: str) -> list[dict]:
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    c={'log':{'loglevel':'warning'},'inbounds':[],'outbounds':[],
       'routing':{'rules':[]}}
    ports={}
    for inbound in config['inbounds']:
        if inbound['tag'] not in ROUTES:
            continue
        tag=inbound['tag'];settings=inbound['streamSettings']['realitySettings']
        key=X25519PrivateKey.from_private_bytes(base64.urlsafe_b64decode(settings['privateKey']+'='*(-len(settings['privateKey'])%4)))
        public=base64.urlsafe_b64encode(key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)).decode().rstrip('=')
        with socket.socket() as s:s.bind(('127.0.0.1',0));port=s.getsockname()[1]
        ports[tag]=port
        c['inbounds'].append({'tag':tag,'listen':'127.0.0.1','port':port,'protocol':'socks','settings':{'auth':'noauth','udp':False}})
        c['outbounds'].append({'tag':'out-'+tag,'protocol':'vless',
          'settings':{'vnext':[{'address':node['ip'],'port':inbound['port'],'users':[{'id':qa_id,'encryption':'none','flow':'xtls-rprx-vision'}]}]},
          'streamSettings':{'network':'tcp','security':'reality','realitySettings':{
            'serverName':SNI[tag],'fingerprint':'chrome','publicKey':public,'shortId':settings['shortIds'][0]}}})
        c['routing']['rules'].append({'type':'field','inboundTag':[tag],'outboundTag':'out-'+tag})
    with tempfile.TemporaryDirectory(prefix='vpn-relay-qa-') as tmp:
        path=Path(tmp)/'client.json';path.write_text(json.dumps(c));path.chmod(0o600)
        with open(Path(tmp)/'client.log','wb') as log:
            process=subprocess.Popen(['/usr/local/bin/xray','run','-config',str(path)],stdout=log,stderr=log)
            try:
                deadline=time.monotonic()+4
                while True:
                    try:
                        for port in ports.values():
                            with socket.create_connection(('127.0.0.1',port),timeout=.3):pass
                        break
                    except OSError:
                        if process.poll() is not None or time.monotonic()>deadline:raise RuntimeError('QA client not ready')
                        time.sleep(.1)
                def one(item):
                    tag,port=item
                    args=['curl','--noproxy','','--socks5-hostname',f'127.0.0.1:{port}','--fail','--silent','--show-error','--max-time','12','https://www.cloudflare.com/cdn-cgi/trace']
                    for attempt in range(2):
                        r=subprocess.run(args,capture_output=True,text=True,timeout=14)
                        fields=dict(line.split('=',1) for line in r.stdout.splitlines() if '=' in line)
                        if r.returncode==0 and fields.get('ip'):
                            return {'route':tag,'ok':True,'exit_ip':fields['ip'],'exit_country':fields.get('loc')}
                    return {'route':tag,'ok':False,'curl_exit':r.returncode,'error':r.stderr[-220:]}
                with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:return list(pool.map(one,ports.items()))
            finally:
                process.terminate()
                try:process.wait(timeout=4)
                except subprocess.TimeoutExpired:process.kill();process.wait()

def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--target',choices=NODES)
    mode=ap.add_mutually_exclusive_group(required=True)
    mode.add_argument('--stage',action='store_true');mode.add_argument('--apply',action='store_true');mode.add_argument('--sync-active',action='store_true')
    ap.add_argument('--config',type=Path,default=Path('/etc/vpn-panel/xray-relay/config.json'))
    ap.add_argument('--assets',type=Path,default=Path('/etc/vpn-panel/xray-geo'))
    args=ap.parse_args()
    if not args.sync_active and not args.target:ap.error('--target is required for stage/apply')
    if args.sync_active:
        topology=json.loads((Path(__file__).resolve().parents[1]/'deploy/public-ingress/topology.json').read_text())
        addresses={r.get(k) for r in topology['routes'] for k in ('relayHost','relayBackupHost')}
        targets=[name for name,node in NODES.items() if node['ip'] in addresses]
    else:targets=[args.target]
    if not targets:return
    raw=json.loads(load_private(args.config));assets={k:load_private(args.assets/k) for k in ['geoip.dat','geosite.dat']}
    failed=False
    for target in targets:
        node=NODES[target];config=prepare(raw,node)
        print(json.dumps({'target':target,'asset_bytes':sum(map(len,assets.values())),'client_counts':{v['tag']:len(v['settings']['clients']) for v in raw['inbounds']}}),flush=True)
        results=[]
        if args.stage:
            qa_id=str(uuid.uuid4());candidate=prepare(raw,node,qa_id)
            install(node,candidate,assets,allow_existing=False)
            try:results=probe(candidate,node,qa_id)
            finally:revision=install(node,config,assets)
        else:revision=install(node,config,assets)
        print(json.dumps({'target':target,'revision':revision,'qa_results':results,'temporary_qa_identity_removed':args.stage,'production_routes_changed':False}),flush=True)
        failed |= any(not r['ok'] for r in results)
    if failed:raise SystemExit(1)
if __name__=='__main__': main()
