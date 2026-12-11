#!/usr/bin/env python3
"""Atomic direct-SNI HAOS cutover using the proven portable HAProxy transaction.

Only alters the six known special TLS ACL/backend blocks, never TGC/VPN.
External TLS probes must match baselines; failures restore the old HAOS config.
"""
from __future__ import annotations
import datetime as dt
import fcntl
import hashlib
import json
import os
import shlex
import time
from pathlib import Path
import subprocess
import sys
import uuid

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'scripts'))
from haos_special_direct import render as render_special
NG_ROOT=Path('/home/vpnuser/ServersAdministartion')
sys.path.insert(0,str(NG_ROOT/'nginx-dev/tools'))
from portable_move import EDGE, edge_call, read_edge, route_blocks, ssh

SOURCE=ROOT/'deploy/haos/recovery-haproxy/haproxy.cfg'
TOPOLOGY=ROOT/'deploy/public-ingress/topology.json'
PLACEMENT=NG_ROOT/'nginx-dev/portable-placement.json'
HOSTS={
    'search.example.com':200,
    'msg.example.com':200,
    'dns.example.com':200,
    'tgb.example.com':200,
    'test.auto-gram.ru':200,
    'gen.example.com':302,
}
PUBLIC_IP='192.0.2.17'

def check_external() -> dict:
    result={}
    for host,wanted in HOSTS.items():
        command=[
            'curl','--noproxy','*','--resolve',f'{host}:443:{PUBLIC_IP}',
            '--connect-timeout','3','--max-time','7','--silent','--show-error',
            '--output','/dev/null','--write-out','%{http_code}|%{ssl_verify_result}',
            f'https://{host}/'
        ]
        for attempt in range(9):
            response=ssh('vusa',shlex.join(command),timeout=12,check=False)
            if response.returncode==0 and response.stdout.decode().strip()==f'{wanted}|0':
                result[host]={'status':wanted,'validTLS':True}
                break
            if attempt<8:time.sleep(0.55)
        else:
            raise RuntimeError('Public HTTPS did not match baseline: '+host)

    return result

def main():
    if os.geteuid()!=0:
        raise SystemExit('Run as root to share the nginxctl move lock and write a rollback receipt')
    canonical=SOURCE.read_text()
    if render_special(canonical)!=canonical:
        raise RuntimeError('Canonical HAOS special route source is stale')
    topology=json.loads(TOPOLOGY.read_text())
    policy=json.loads(PLACEMENT.read_text())
    # The same lock serializes this HAOS SNI change with portable nginx moves.
    state=Path('/var/lib/nginx-dev/portable-move')
    state.mkdir(exist_ok=True)
    tx='special-direct-'+dt.datetime.now(dt.timezone.utc).strftime('%Y%m%dT%H%M%SZ')+'-'+uuid.uuid4().hex[:7]
    directory=state/tx
    directory.mkdir(mode=0o700)
    with (state/'lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        current=read_edge()
        previous=current['config']
        desired=render_special(previous)
        new_hash=hashlib.sha256(desired.encode()).hexdigest()
        if desired==previous:
            print(json.dumps({'phase':'already-direct','tx':tx}))
            return
        # Only targeted chunks can differ; render() never copies global config
        # from the source, preserving all live auth, regional and portable routes.
        (directory/'haos.before.cfg').write_text(previous)
        (directory/'haos.after.cfg').write_text(desired)
        os.chmod(directory/'haos.before.cfg',0o600)
        os.chmod(directory/'haos.after.cfg',0o600)
        receipt={'transaction':tx,'phase':'prepare','specialHosts':list(HOSTS)}
        def save():
            (directory/'receipt.json').write_text(json.dumps(receipt,indent=2)+'\n')
        save()
        baseline=check_external()
        require_proof=route_blocks(policy,topology)
        package={'expected':current['sha256'],'config':desired,'blocks':require_proof,
                 'placement':policy,'transaction':tx,'runtimeOnly':False,'updates':[]}
        switched=False
        try:
            edge=edge_call(EDGE,package,timeout=35)
            switched=True
            receipt['phase']='switched'
            receipt['edge']={k:edge.get(k) for k in ('accepted','sha256','method')}
            save()
            if read_edge()['sha256']!=new_hash:raise RuntimeError('HAOS source did not converge to desired SHA')
            checked=check_external()
            receipt['phase']='accepted'
            receipt['baseline']=baseline
            receipt['proof']=checked
            save()
            print(json.dumps({'phase':'accepted','transaction':tx,
                              'specialHosts':checked,'edgeMethod':edge.get('method'),
                              'haosBackup':str(directory/'haos.before.cfg')}))
        except BaseException as error:
            if switched:
                now=read_edge()
                if now['sha256']!=new_hash:
                    receipt['rollback']='not-attempted-concurrent-change'
                else:
                    try:
                        rollback={'expected':now['sha256'],'config':previous,
                                  'blocks':require_proof,'placement':policy,
                                  'transaction':tx+'-rollback','runtimeOnly':False,'updates':[]}
                        edge_call(EDGE,rollback,timeout=35)
                        receipt['rollback']='restored'
                    except Exception as issue:
                        receipt['rollback']='failed: '+type(issue).__name__
            receipt['phase']='failed'
            receipt['error']=str(error)[:400]
            save()
            raise

if __name__=='__main__':
    main()
