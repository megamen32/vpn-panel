"""Stage private Xray configuration over SSH stdin.

Host inventory and tailnet routes come from operatorTools.vpsLane in the
protected infrastructure JSON. Public examples have no deployable targets.
"""
import argparse
import copy
import io
import json
import os
from pathlib import Path
import shlex
import subprocess as sp
import tarfile
import tempfile
import ipaddress
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
from operator_config import section as operator_section, text as operator_text

base = Path(__file__).resolve().parent
settings = operator_section("vpsLane")
hosts = settings.get("hosts", {})
addresses = settings.get("addresses", {})
if not isinstance(hosts, dict) or not isinstance(addresses, dict):
    raise ValueError("vpsLane hosts and addresses must be objects")
for name, row in addresses.items():
    if not isinstance(name, str) or not isinstance(row, (list, tuple)) or len(row) != 3:
        raise ValueError("invalid VPS lane address entry")
    if any(not isinstance(item, str) or not item for item in row):
        raise ValueError("invalid VPS lane address value")
    ipaddress.ip_address(row[0])
    tail = ipaddress.ip_address(row[1])
    if tail not in ipaddress.ip_network("100.64.0.0/10") or not isinstance(row[2], str) or not row[2]:
        raise ValueError("invalid VPS lane address target")

tail_direct = settings.get("tailDirect", {})
if not isinstance(tail_direct, dict):
    raise ValueError("invalid VPS lane direct allowlist")
for address, ports in tail_direct.items():
    if not isinstance(address, str) or ipaddress.ip_address(address) not in ipaddress.ip_network("100.64.0.0/10"):
        raise ValueError("direct VPS lane target must be a tailnet address")
    if not isinstance(ports, list) or not ports or any(not isinstance(port, str) or not port.isdecimal() or not 1 <= int(port) <= 65535 for port in ports):
        raise ValueError("invalid direct VPS lane ports")


def host_settings(host):
    profile = hosts.get(host)
    required = ("ssh", "folder", "mount", "arch", "interface", "helperContainer")
    if not isinstance(profile, dict) or any(key not in profile for key in required):
        raise ValueError("configure the selected vpsLane host before installation")
    if not isinstance(profile["ssh"], list) or not profile["ssh"] or any(not isinstance(arg, str) or not arg for arg in profile["ssh"]):
        raise ValueError("invalid VPS lane SSH arguments")
    if any(not isinstance(profile[key], str) or not profile[key] for key in required[1:]):
        raise ValueError("invalid VPS lane host settings")
    if profile["arch"] not in ("amd64", "arm64"):
        raise ValueError("unsupported VPS lane architecture")
    for flag in ("needsSudo", "userspaceTailnet"):
        if type(profile.get(flag, False)) is not bool:
            raise ValueError("invalid VPS lane host mode")
    return profile

def config(host):
    profile = host_settings(host)
    if not addresses:
        raise ValueError("configure vpsLane addresses before installation")
    source_path = operator_text("vpsLane.sourceXrayConfig", "/etc/vpn-panel/xray-relay/config.json",
                                env="VPN_LANE_SOURCE_XRAY_CONFIG", required=True)
    relay_host = operator_text("vpsLane.relaySsh", env="VPN_LANE_RELAY_SSH", required=True)
    relay_path = operator_text("vpsLane.relayConfigPath", "/etc/vpn-panel/vps-lane/client.json",
                               env="VPN_LANE_RELAY_CONFIG", required=True)
    canon = json.loads(sp.check_output(['sudo','-n','cat',source_path]))
    source = {o['tag']:o for o in canon['outbounds']}
    relay = json.loads(sp.check_output(['ssh',relay_host,'cat '+shlex.quote(relay_path)]))
    outs = [dict(tag='direct',protocol='freedom'),relay]
    if profile.get('userspaceTailnet', False):
        relay['streamSettings']['sockopt']=dict(dialerProxy='relay-tailnet')
        outs.append(dict(tag='relay-tailnet',protocol='http',settings=dict(servers=[dict(address='127.0.0.1',port=19842)])))
    ins = [dict(tag='lane',listen='0.0.0.0',port=12556,protocol='dokodemo-door',
                settings=dict(network='tcp',followRedirect=True),streamSettings=dict(sockopt=dict(tproxy='tproxy'))),
           dict(tag='check',listen='127.0.0.1',port=19840,protocol='http')]
    rules,balancers,targets=[],[],[]
    for name,(ip,tail,tag) in addresses.items():
        peer=copy.deepcopy(source[tag])
        peer['tag']=name+'-peer'
        peer['settings']['vnext'][0]['address']=ip
        peer['streamSettings'].get('sockopt',{}).pop('dialerProxy',None)
        outs.append(peer)
        last=dict(protocol='freedom',settings=dict(redirect=tail+':0')) if not profile.get('userspaceTailnet', False) else dict(
            protocol='http',settings=dict(servers=[dict(address='127.0.0.1',port=19842)]))
        last['tag']=name+'-tail'
        outs.append(last)
        tags=['direct','relay']+[p+'-peer' for p in addresses if p!=name]+[last['tag']]
        ports=[]
        for i,hop in enumerate(tags):
            port=19850+len(targets)*5+i
            probe='probe-'+str(port)
            ins.append(dict(tag=probe,listen='127.0.0.1',port=port,protocol='http'))
            rules.append(dict(type='field',inboundTag=[probe],outboundTag=hop))
            ports.append(port)
        targets.append(dict(Name=name,IP=ip,Tags=tags,Ports=ports))
        rules.append(dict(type='field',inboundTag=['lane','check'],ip=[ip],balancerTag=name))
        balancers.append(dict(tag=name,selector=['direct']))
    return dict(log=dict(loglevel='warning',access='/dev/stdout'),api=dict(tag='api',listen='127.0.0.1:19841',services=['RoutingService']),
                inbounds=ins,outbounds=outs,routing=dict(rules=rules,balancers=balancers)),targets

def install(host):
    profile=host_settings(host)
    ssh,folder,mount,arch,dev,helper=(profile[key] for key in
        ("ssh","folder","mount","arch","interface","helperContainer"))
    def run(cmd,data=None):
        if profile.get('needsSudo', False): cmd='sudo -n sh -c '+shlex.quote(cmd)
        return sp.check_output(['ssh',*ssh,cmd],input=data).decode().strip()
    extra=''
    if profile.get('userspaceTailnet', False):
        # This is only the initial bind. Enable the separate tail rebind timer
        # for this profile so a later overlay generation needs no full install.
        app=shlex.quote(profile["tailnetContainer"])
        root=run("docker inspect "+app+" -f '{{.GraphDriver.Data.MergedDir}}'")
        if not Path(root).is_absolute() or "," in root:
            raise ValueError("Tailscale app has no usable overlay mount")
        run("docker exec "+app+" test -S /run/tailscale/tailscaled.sock")
        bind=shlex.quote(f'type=bind,src={root}/run/tailscale,dst=/tailscale,readonly')
        extra=f'-e HAOS_TAIL=1 -e VPN_LANE_TAIL_CONFIG=/lane/tail-config.json --mount {bind}'
    image=run("docker inspect vpn-public-regional-relays -f '{{.Image}}'")
    netimage=run("docker inspect "+helper+" -f '{{.Image}}'")
    cfg,targets=config(host)
    with tempfile.TemporaryDirectory() as tmp:
        binary=Path(tmp)/'controller'
        sp.run(['go','build','-o',binary,'controller.go','tail.go'],cwd=base,check=True,
               env=dict(os.environ,GOARCH=arch,CGO_ENABLED='0',GOOS='linux'))
        blob=io.BytesIO()
        with tarfile.open(fileobj=blob,mode='w:gz') as tar:
            tar.add(binary,arcname='controller')
            tar.add(base/'capture.sh',arcname='capture.sh')
            for name,obj in [('config.json',cfg),('targets.json',targets),('tail-config.json',dict(routes={row[0]:row[1] for row in addresses.values()},direct=settings.get('tailDirect',{})))]:
                data=json.dumps(obj).encode()
                info=tarfile.TarInfo(name);info.mode=0o600;info.size=len(data)
                tar.addfile(info,io.BytesIO(data))
        run(f'umask 077; mkdir -p {folder} && tar xzf - -C {folder}',blob.getvalue())
    volume=f'-v {mount}:/lane:ro'
    run(f'docker run --rm {volume} {image} xray run -test -c /lane/config.json')
    for name,args in [
      ('xray',f'--cap-add NET_ADMIN {image} xray run -c /lane/config.json'),
      ('controller',f'{extra} --entrypoint /lane/controller {image}'),
      ('capture',f'--no-healthcheck --cap-add NET_ADMIN -e LAN_DEV={dev} --entrypoint sh {netimage} /lane/capture.sh')]:
        run(f'docker rm -f vps-lane-{name} >/dev/null 2>&1 || true; docker run -d --restart unless-stopped --name vps-lane-{name} --network host {volume} {args}')
    print(host,'installed')
if __name__=='__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('host',choices=hosts)
    install(parser.parse_args().host)
