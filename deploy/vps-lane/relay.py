"""Install the dedicated tailnet VLESS inbound on the relay. Run as root."""
import json
import os
import subprocess
import uuid
from pathlib import Path

os.umask(0o077)
root = Path('/etc/vpn-panel/vps-lane')
root.mkdir(parents=True, exist_ok=True)
image = subprocess.check_output(['docker','inspect','-f','{{.Image}}','vpn-public-regional-relays'], text=True).strip()
if not (root/'identity.json').exists():
    identity = dict(id=str(uuid.uuid4()))
    (root/'identity.tmp').write_text(json.dumps(identity))
    (root/'identity.tmp').replace(root/'identity.json')
i = json.loads((root/'identity.json').read_text())
address = '100.64.77.14'
config = dict(inbounds=[dict(listen=address,port=23449,protocol='vless',
    settings=dict(clients=[dict(id=i['id'])],decryption='none'))],
    outbounds=[dict(protocol='freedom')])
(root/'config.json').write_text(json.dumps(config))
client = dict(tag='relay',protocol='vless',settings=dict(vnext=[dict(address=address,port=23449,
    users=[dict(id=i['id'],encryption='none')])]),streamSettings=dict(network='tcp'))
(root/'client.json').write_text(json.dumps(client))
mount = ['-v',str(root/'config.json')+':/runtime.json:ro']
subprocess.run(['docker','run','--rm',*mount,image,'xray','run','-test','-c','/runtime.json'],check=True)
name = 'vps-lane-relay'
if subprocess.run(['docker','inspect',name],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL).returncode:
    subprocess.run(['docker','run','-d','--name',name,'--restart=unless-stopped','--network=host',
                    *mount,image,'xray','run','-c','/runtime.json'],check=True)
else:
    subprocess.run(['docker','restart',name],check=True)
