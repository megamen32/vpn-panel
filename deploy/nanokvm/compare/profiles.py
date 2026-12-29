import json, re, sys
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path


def outbound(row, tag, x):
    server = str(IPv4Address(row['server']))
    if x:
        user = dict(id=row['uuid'], encryption='none', flow='xtls-rprx-vision')
        reality = dict(serverName=row['sni'], publicKey=row['key'], shortId=row['short_id'], fingerprint='chrome')
        return dict(tag=tag, protocol='vless', settings=dict(address=server, port=row['port'], **user),
                    streamSettings=dict(network='tcp', security='reality', realitySettings=reality))
    reality = dict(enabled=True, public_key=row['key'], short_id=row['short_id'])
    return dict(tag=tag, type='vless', server=server, server_port=row['port'], uuid=row['uuid'],
                flow='xtls-rprx-vision', network='tcp', tls=dict(enabled=True, server_name=row['sni'],
                utls=dict(enabled=True, fingerprint='chrome'), reality=reality))


def profiles(c):
    ip = IPv4Address(c['listen'])
    if not any(ip in IPv4Network(n) for n in ('127.0.0.0/8','10.0.0.0/8','172.16.0.0/12','192.168.0.0/16')):
        raise ValueError('expected loopback or private LAN address')
    lan, upstream = str(ip), str(IPv4Address(c['resolver']))
    dp, hp, pp, up = (c[k+'_port'] for k in ('dns','https','proxy','resolver'))
    if not (IPv4Address(upstream).is_global or (ip.is_loopback and IPv4Address(upstream).is_loopback and up != dp)):
        raise ValueError('use independent public IPv4 DNS or separate loopback fixture')
    routes = [('via' if not i else f'via{i}', r) for i,r in enumerate(c['routes'])]
    names = [s for _,r in routes for s in r['suffixes']]
    if not names or any(not re.fullmatch(r'[a-z0-9-]+(?:\.[a-z0-9-]+)+', s) or
                        any(('.'+s).endswith('.'+other) for other in names[:i]+names[i+1:]) for i,s in enumerate(names)):
        raise ValueError('use non-overlapping lowercase DNS suffixes')
    domains = ['domain:'+s for s in names]
    return {
        'xray': dict(log=dict(loglevel='warning',access='none'),
            dns=dict(hosts={d:lan for d in domains}, servers=[dict(address=upstream,port=up)]),
            inbounds=[dict(tag='dns', listen=lan, port=dp, protocol='dokodemo-door',
                           settings=dict(address=upstream,port=up,network='tcp,udp')),
                      dict(tag='edge', listen=lan, port=hp, protocol='dokodemo-door',
                           settings=dict(address='127.0.0.1',port=443,network='tcp'),
                           sniffing=dict(enabled=True,destOverride=['tls'])),
                      dict(tag='local',listen='127.0.0.1',port=pp,protocol='socks',settings=dict(udp=False))],
            outbounds=[outbound(r,t,True) for t,r in routes]+[
                dict(tag='resolve',protocol='dns',settings=dict(rewriteNetwork='udp',rules=[
                    dict(action='return',domain=domains,qType='28,64,65',rCode=0),
                    dict(action='hijack',domain=domains,qType='1'),dict(action='direct')])),
                dict(tag='direct',protocol='freedom'),dict(tag='deny',protocol='blackhole')],
            routing=dict(rules=[dict(inboundTag=['dns'],outboundTag='resolve')]+[
                dict(inboundTag=['edge','local'],domain=['domain:'+s for s in r['suffixes']],outboundTag=t) for t,r in routes]+[
                dict(inboundTag=['edge'],outboundTag='deny'),dict(network='tcp,udp',outboundTag='direct')])),
        'sing-box': dict(log=dict(level='warn'),
            dns=dict(servers=[dict(type='udp',tag='public',server=upstream,server_port=up)],rules=[
                dict(domain_suffix=names,query_type=['A'],action='predefined',answer=[f'* 30 IN A {lan}']),
                dict(domain_suffix=names,query_type=['AAAA','SVCB','HTTPS'],action='predefined',rcode='NOERROR')]),
            inbounds=[dict(type='direct',tag='dns',listen=lan,listen_port=dp),
                      dict(type='direct',tag='edge',listen=lan,listen_port=hp,network='tcp',override_port=443,
                           sniff=True,sniff_override_destination=True),
                      dict(type='socks',tag='local',listen='127.0.0.1',listen_port=pp)],
            outbounds=[outbound(r,t,False) for t,r in routes]+[dict(type='direct',tag='direct')],
            route=dict(final='direct',rules=[dict(inbound='dns',action='hijack-dns')]+[
                dict(inbound=['edge','local'],domain_suffix=r['suffixes'],outbound=t) for t,r in routes]+[
                dict(inbound='edge',action='reject')]))}


if __name__ == '__main__':
    source, dest = map(Path, sys.argv[1:])
    if source.stat().st_mode & 0o077:
        sys.exit('private input must be mode 0600')
    configs = profiles(json.loads(source.read_text()))
    dest.mkdir(mode=0o700)
    for engine, config in configs.items():
        path = dest/(engine+'.json')
        path.touch(mode=0o600, exist_ok=False)
        path.write_text(json.dumps(config, indent=2)+'\n')
