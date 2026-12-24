#!/usr/bin/env python3
"""CAS-update the single Rybbit stats SNI rule on the live HAOS edge."""
import datetime
import fcntl
import hashlib
import pathlib
import subprocess
import sys
import time

sys.path.insert(0, '/home/vpnuser/ServersAdministartion/nginx-dev/tools')
import portable_move

RULE = '    use_backend be_100_https if { req.ssl_sni -i stats.airlock.example.com }\n'
ANCHOR = '    acl direct_airlock_apex req.ssl_sni -i airlock.example.com\n'


def render(text):
    if text.count(ANCHOR) != 1 or RULE in text:
        raise ValueError('unexpected live SNI configuration')
    if 'server vpnuser100_tls 10.77.0.11:14443 send-proxy-v2' not in text:
        raise ValueError('expected PROXY-preserving backend missing')
    return text.replace(ANCHOR, RULE + ANCHOR, 1)


EDGE = r'''import hashlib,json,os,pathlib,signal,subprocess,sys
p=json.load(sys.stdin); path=pathlib.Path('/data/haproxy.cfg'); old=path.read_bytes()
if hashlib.sha256(old).hexdigest()!=p['expected']:raise ValueError('concurrent change')
root=pathlib.Path('/data/portable-nginx');root.mkdir(mode=0o700,exist_ok=True)
backup=root/(p['transaction']+'.before.cfg');backup.write_bytes(old);backup.chmod(0o600)
tmp=pathlib.Path('/data/haproxy.stats.pending');tmp.write_text(p['config']);tmp.chmod(0o600)
r=subprocess.run(['haproxy','-c','-f',str(tmp),'-f','/data/router-users.cfg'],capture_output=True,text=True)
if r.returncode:raise RuntimeError(r.stderr[-1000:])
if hashlib.sha256(path.read_bytes()).hexdigest()!=p['expected']:raise ValueError('concurrent change')
os.replace(tmp,path)
try:os.kill(int(subprocess.check_output(['pgrep','-o','haproxy'],text=True)),signal.SIGUSR2)
except BaseException:path.write_bytes(old);raise
print(json.dumps({'sha256':hashlib.sha256(path.read_bytes()).hexdigest(),'backup':str(backup)}))'''


def probe():
    ssh = ['ssh', '-T', '-o', 'BatchMode=yes', '-o', 'IdentitiesOnly=yes', '-o',
           'StrictHostKeyChecking=yes', '-o', 'ConnectTimeout=5', '-o',
           'UserKnownHostsFile=/home/vpnuser/.ssh/gptadmin_airlockrun_known_hosts',
           '-i', '/home/vpnuser/.ssh/gptadmin_airlockrun_ru_ed25519', 'gptadmin-admin@airlockrun.ru']
    command = "for u in https://stats.airlockrun.ru/api/health https://airlock.example.com/; do curl --noproxy '*' -sS -o /dev/null -w '%{http_code} %{ssl_verify_result}\\n' --max-time 10 \"$u\" || exit; done"
    result = subprocess.run(ssh + [command], capture_output=True, text=True, timeout=30, check=True)
    if result.stdout.splitlines() != ['200 0', '200 0']:
        raise RuntimeError('VPS stats or sibling HTTPS check failed: ' + repr(result.stdout))


def main():
    state = pathlib.Path('/var/lib/nginx-dev/portable-move')
    name = 'rybbit-stats-' + datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    directory = state / name
    directory.mkdir(mode=0o700)
    with (state / 'lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        current = portable_move.read_edge()
        old = current['config']
        new = render(old)
        (directory / 'before.cfg').write_text(old)
        (directory / 'after.cfg').write_text(new)
        result = portable_move.edge_call(EDGE, {'expected': current['sha256'], 'config': new, 'transaction': name}, timeout=35)
        try:
            for attempt in range(8):
                try:
                    probe()
                    break
                except (RuntimeError, subprocess.CalledProcessError):
                    if attempt == 7:
                        raise
                    time.sleep(1)
        except BaseException:
            now = portable_move.read_edge()
            if now['sha256'] != hashlib.sha256(new.encode()).hexdigest():
                raise RuntimeError('public check failed and HAOS changed concurrently; rollback not attempted')
            portable_move.edge_call(EDGE, {'expected': now['sha256'], 'config': old, 'transaction': name + '-rollback'}, timeout=35)
            raise
        print('stats and sibling HTTPS verified; rollback:', directory / 'before.cfg', result['backup'])


if __name__ == '__main__':
    main()
