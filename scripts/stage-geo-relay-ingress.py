#!/usr/bin/env python3
"""Stage live GeoAuto ingress changes, without install or reload."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import uuid

ROOT = Path(__file__).resolve().parents[1]
EXPECTED = {'be_smart_de': ('smart-de-relay', 23445), 'be_full_de': ('full-de-relay', 23444),
            'be_smart_us': ('smart-us-relay', 23447), 'be_full_us': ('full-us-relay', 23446),
            'be_fi_helsinki': ('fi-helsinki-relay', 23448)}
SECTION = re.compile(rb'^(?:backend|frontend|listen|peers|global|defaults|userlist|resolvers|program|cache|mailers|ring|traces|fcgi-app)\s+', re.M)

def sha(data):
    return hashlib.sha256(data).hexdigest()

def require_cas(expected, current):
    if sha(current) != expected:
        raise ValueError('live configuration changed during staging (CAS mismatch)')

def rewrite(data, routes):
    if len(routes) != 5 or {r['backend'] for r in routes} != set(EXPECTED):
        raise ValueError('unexpected route set')
    result = data
    counts = {}
    for route in routes:
        name = route['backend']
        ident, port = EXPECTED[name]
        if (route['id'], route['relayPort'], route.get('relayHost'), route.get('relayBackupHost')) != (ident, port, '10.77.0.11', '10.77.0.40'):
            raise ValueError('unexpected route identity, port or placement')
        header = re.compile(rb'^backend[ \t]+' + name.encode() + rb'[ \t]*\r?$', re.M)
        matches = list(header.finditer(result))
        if len(matches) != 1:
            raise ValueError('missing or duplicate backend: ' + name)
        start = matches[0].end()
        endmatch = SECTION.search(result, start)
        end = endmatch.start() if endmatch else len(result)
        block = result[start:end]
        server_re = re.compile(rb'^[ \t]*server[ \t]+([^\s]+)[ \t]+([^\s]+)([^\r\n]*)(\r?\n|$)', re.M)
        servers = list(server_re.finditer(block))
        allowed = {ident.encode(), (ident + '-backup').encode()}
        names = [m.group(1) for m in servers]
        if len(servers) not in (1, 2) or len(set(names)) != len(names) or set(names) not in ({ident.encode()}, allowed):
            raise ValueError('server collision or missing server in ' + name)
        for match in servers:
            if not re.fullmatch(rb'(?:127\.0\.0\.1|192\.168\.2\.(?:5|100|101)):' + str(port).encode(), match.group(2)):
                raise ValueError('unexpected server endpoint in ' + name)
            if not re.fullmatch(rb'[ \t]+check[ \t]+inter[ \t]+5s[ \t]+fall[ \t]+2[ \t]+rise[ \t]+1(?:[ \t]+backup)?[ \t]*', match.group(3)):
                raise ValueError('unexpected server options in ' + name)
            if match.group(1).endswith(b'-backup') != bool(re.search(rb'\bbackup\b', match.group(3))):
                raise ValueError('ambiguous backup in ' + name)
        if names[0] != ident.encode():
            raise ValueError('unexpected server order in ' + name)
        newline = b'\r\n' if b'\r\n' in block else b'\n'
        indent = re.match(rb'[ \t]*', servers[0].group()).group()
        lines = [indent + b'server ' + ident.encode() + b' 10.77.0.11:' + str(port).encode() + b' check inter 5s fall 2 rise 1' + newline,
                 indent + b'server ' + (ident + '-backup').encode() + b' 10.77.0.40:' + str(port).encode() + b' check inter 5s fall 2 rise 1 backup' + newline]
        pieces = []; pos = 0
        for index, match in enumerate(servers):
            pieces.extend((block[pos:match.start()], lines[index]))
            if index == 0 and len(servers) == 1:
                pieces.append(lines[1])
            pos = match.end()
        pieces.append(block[pos:])
        result = result[:start] + b''.join(pieces) + result[end:]
        counts[name] = {'before_servers': len(servers), 'after_servers': 2}
    return result, counts

def run(args, data=None):
    p = subprocess.run(args, input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
    if p.returncode:
        raise RuntimeError('command failed: ' + args[0] + ' (exit ' + str(p.returncode) + ')')
    return p.stdout

def stage(output):
    topology = json.loads((ROOT / 'deploy/public-ingress/topology.json').read_text())
    ha = topology['haos']; container = ha['container']; config = ha['configPath']; auth = ha['authPath']
    for value in (container, config, auth, ha['sshHost']):
        if not re.fullmatch(r'[a-zA-Z0-9_./@:-]+', value):
            raise ValueError('unsafe topology value')
    ssh = ['ssh', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes', '-o', 'ConnectTimeout=5', '-p', str(ha['sshPort']), ha['sshHost']]
    def remote(*args, data=None):
        return run(ssh + [shlex.join(args)], data)
    def fetch_ha():
        return remote('docker', 'exec', container, 'cat', config)
    def fetch_local():
        return run(['sudo', '-n', 'cat', '/etc/haproxy/haproxy.cfg'])
    output = Path(output).absolute()
    output.mkdir(mode=0o700, parents=False, exist_ok=False)
    os.chmod(output, 0o700)
    ha_before = fetch_ha(); local_before = fetch_local()
    ha_candidate, ha_counts = rewrite(ha_before, topology['routes'])
    local_candidate, local_counts = rewrite(local_before, topology['routes'])
    for name, contents in [('haos-before.cfg', ha_before), ('server100-before.cfg', local_before),
                           ('haos-candidate.cfg', ha_candidate), ('server100-candidate.cfg', local_candidate)]:
        fd = os.open(output / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, 'wb') as f:
            f.write(contents)
    remote_path = '/data/.geo-relay-stage-' + uuid.uuid4().hex + '.cfg'
    try:
        remote('docker', 'exec', '-i', container, 'sh', '-c', 'umask 077; set -C; cat > "$1"', 'sh', remote_path, data=ha_candidate)
        remote('docker', 'exec', container, 'haproxy', '-c', '-f', remote_path, '-f', auth)
    finally:
        remote('docker', 'exec', container, 'rm', '-f', remote_path)
    run(['sudo', '-n', '/usr/sbin/haproxy', '-c', '-f', str(output / 'server100-candidate.cfg')])
    require_cas(sha(ha_before), fetch_ha())
    require_cas(sha(local_before), fetch_local())
    manifest = {'status': 'validated-stage-only', 'haos': {'container': container, 'live_path': config, 'auth_path': auth,
                 'before_sha256': sha(ha_before), 'candidate_sha256': sha(ha_candidate), 'backends': ha_counts},
                'server100': {'live_path': '/etc/haproxy/haproxy.cfg', 'before_sha256': sha(local_before),
                              'candidate_sha256': sha(local_candidate), 'backends': local_counts}}
    fd = os.open(output / 'manifest.json', os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'w') as f:
        json.dump(manifest, f, indent=2); f.write('\n')
    print(json.dumps({'status': manifest['status'], 'directory': str(output), 'manifest': str(output / 'manifest.json')}))

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', required=True, help='new private staging directory')
    args = parser.parse_args()
    stage(args.output)
