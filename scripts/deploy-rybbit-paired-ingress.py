#!/usr/bin/env python3
"""Coordinated exact-name router/HAOS update with scoped rollback."""
import datetime
import fcntl
import hashlib
import pathlib
import subprocess
import sys
import time

sys.path.insert(0, '/home/vpnuser/ServersAdministartion/nginx-dev/tools')
import portable_move
sys.path.insert(0, '/home/vpnuser/apps/vpn-panel/scripts')
from deploy_rybbit_paired_helpers import HAOS_APPLY, ROUTER_APPLY, probe, counters, direct_probe, generations

HAOS_ANCHOR = '    acl direct_airlock_apex req.ssl_sni -i airlock.example.com\n'
HAOS_RULE = '    use_backend be_100_https if { req.ssl_sni -i stats.airlock.example.com }\n'
ROUTER_ANCHOR = '    acl is_became req.ssl_sni -i became.example.com\n'
ROUTER_RULE = '    use_backend rybbit_stats_proxy if { req.ssl_sni -i stats.airlock.example.com }\n'
BACKEND = '\nbackend rybbit_stats_proxy\n    mode tcp\n    server haos 10.77.0.12:8443 send-proxy-v2 check inter 3s fall 2 rise 2\n'


def router_read():
    r = subprocess.run(['sudo', '-u', 'vpnuser', 'ssh', '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=5', 'root@10.77.0.10', 'cat /etc/haproxy-became.cfg'], capture_output=True, timeout=15, check=True)
    return r.stdout


def router_apply(expected, content, tx):
    if not content.endswith(b'\n') or b"\x00" in content or b"\nRYBBIT_CONFIG_END\n" in content:
        raise ValueError('unsupported router configuration bytes')
    script = ROUTER_APPLY.replace('@@CONTENT@@', content.decode('utf-8'))
    r = subprocess.run(['sudo', '-u', 'vpnuser', 'ssh', '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=5', 'root@10.77.0.10', 'sh -s -- ' + expected + ' ' + tx], input=script, text=True, capture_output=True, timeout=35)
    if r.returncode:
        raise RuntimeError('router apply failed: ' + r.stderr[-400:])
    return r.stdout.strip()


def digest(text):
    return hashlib.sha256(text if isinstance(text, bytes) else text.encode()).hexdigest()


def main():
    root = pathlib.Path('/var/lib/nginx-dev/portable-move')
    tx = 'rybbit-paired-' + datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    directory = root / tx
    directory.mkdir(mode=0o700)
    with (root / 'lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        h = portable_move.read_edge(); oldh = h['config']; oldr = router_read()
        if oldh.count(HAOS_ANCHOR) != 1 or HAOS_RULE in oldh or oldr.count(ROUTER_ANCHOR.encode()) != 1 or ROUTER_RULE.encode() in oldr or b'backend rybbit_stats_proxy' in oldr:
            raise RuntimeError('unexpected current route configuration')
        if 'server vpnuser100_tls 10.77.0.11:14443 send-proxy-v2' not in oldh or 'acl router_proxy_peer src 10.77.0.10' not in oldh:
            raise RuntimeError('trusted decoder or origin transport missing')
        newh = oldh.replace(HAOS_ANCHOR, HAOS_RULE + HAOS_ANCHOR, 1)
        newr = oldr.replace(ROUTER_ANCHOR.encode(), (ROUTER_RULE + ROUTER_ANCHOR).encode(), 1) + BACKEND.encode()
        direct_probe(tx + '-before')
        prior_generations = generations()
        for file, content in [('haos.before',oldh),('haos.after',newh),('router.before',oldr),('router.after',newr)]:
            (directory / file).write_bytes(content if isinstance(content, bytes) else content.encode())
        haos_done = router_done = False
        try:
            portable_move.edge_call(HAOS_APPLY, {'expected':h['sha256'],'config':newh,'transaction':tx}, timeout=35)
            haos_done = True
            router_apply(digest(oldr), newr, tx)
            router_done = True
            new_generations = generations()
            print('worker generations before/after', prior_generations, new_generations, flush=True)
            if any(a == b for a, b in zip(prior_generations, new_generations)):
                raise RuntimeError('HAProxy worker generation did not change')
            before = counters()
            for attempt in range(10):
                if direct_probe(tx + '-active-' + str(attempt)):
                    break
                if attempt == 9:
                    raise RuntimeError('fresh direct VPS upstream failed')
                time.sleep(1)
            for attempt in range(10):
                try:
                    probe()
                    break
                except RuntimeError:
                    if attempt == 9: raise
                    time.sleep(1)
            print('Paired routes accepted; rollback data:', directory)
        except BaseException:
            if router_done:
                try:
                    after = counters()
                    print('HAOS backend counter delta:', {key: after.get(key,0)-before.get(key,0) for key in before}, flush=True)
                except Exception as error:
                    print('HAOS counter evidence unavailable:', type(error).__name__, flush=True)
                print('Router frontend has no configured HAProxy stats socket; selected backend counter unavailable', flush=True)
            if router_done:
                router_apply(digest(newr), oldr, tx + '-rollback')
            if haos_done:
                now = portable_move.read_edge()
                if now['sha256'] != digest(newh): raise RuntimeError('HAOS changed concurrently; manual rollback required')
                portable_move.edge_call(HAOS_APPLY, {'expected':now['sha256'],'config':oldh,'transaction':tx+'-rollback'}, timeout=35)
            direct_probe(tx + '-restored')
            raise


if __name__ == '__main__':
    main()
