#!/usr/bin/env python3
"""Sync Intel LAN transport and routes from HAOS and the VPN Panel.

This runs as a root launchd one-shot. Tokens and transport JSON stay in memory
and protected files; output is limited to status codes and region tags.
"""
from concurrent.futures import ThreadPoolExecutor
import fcntl
import hashlib
import http.client
import json
import os
import re
from pathlib import Path
import subprocess
import tempfile
import time
import urllib.parse
import urllib.request

import render_configs
from exit_plan import next_exit

ROOT=Path('/usr/local/libexec/haos-intel')
CONFIG=ROOT/'config/singbox.json'
DNS_CONFIG=ROOT/'config/smartdns.json'
SYNC_LOCK=Path('/var/root/.config/gptadmin-router/haos-intel-sync.lock')
PENDING=ROOT/'config/panel-policy-pending.json'
BINARY=ROOT/'sing-box'
SERVICE='system/com.bezrabotnyi.haos-intel-singbox-stage'
API='http://127.0.0.1:9095'
SELECTORS=render_configs.SELECTORS
# Another name than before: the older file kept a count, not the planner's state.
CHOICE=ROOT/'config/exit-choice.json'
PLANNER=ROOT/'bez-plan'
TRACE='https://www.cloudflare.com/cdn-cgi/trace'
PROBE='https://cdn.platform.openai.com/deployments/chatkit/chatkit.js'
MAX_BYTES=2_000_000


def read_json(path):
    data=path.read_bytes()
    if len(data)>MAX_BYTES:raise ValueError('CONFIG_TOO_LARGE')
    return json.loads(data)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,req,fp,code,msg,headers,newurl):
        return None


def fetch_policy(dns_config):
    sync=dns_config['sync']
    url=sync['url']
    if not url.startswith('https://vpn.example.com/api/internal/smart-dns/'):
        raise ValueError('UNTRUSTED_POLICY_URL')
    token=sync['token']
    req=urllib.request.Request(url,headers={'Authorization':'Bearer '+token})
    with urllib.request.build_opener(NoRedirect()).open(req,timeout=12) as response:
        data=response.read(MAX_BYTES+1)
    if len(data)>MAX_BYTES:raise ValueError('POLICY_TOO_LARGE')
    body=json.loads(data)
    if body.get('ok') is not True or not isinstance(body.get('policy'),dict):
        raise ValueError('INVALID_POLICY_RESPONSE')
    return body['policy']


def fetch_haos_transport():
    inner=['ssh','-o','BatchMode=yes','-o','ConnectTimeout=6','haos',
           'docker','exec','app_00000000_bezrabotnyi_transparent_smart_edge',
           'cat','/data/singbox.json']
    user=render_configs.operator_text("portableHaosIntel.haosSshUser", env="BEZ_PORTABLE_HAOS_SSH_USER", required=True)
    command=['/usr/bin/sudo','-n','-H','-u',user,'/usr/bin/ssh',
             '-o','BatchMode=yes','-o','StrictHostKeyChecking=yes','-o','ConnectTimeout=7',
             'example.com']+inner
    p=subprocess.run(command,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=18,check=True)
    if len(p.stdout)>MAX_BYTES:raise ValueError('TRANSPORT_TOO_LARGE')
    return json.loads(p.stdout)


def preserve_portable_groups(source,current):
    """Retain Intel-only selectors absent from the HAOS base snapshot."""
    source=json.loads(json.dumps(source))
    tags={x.get('tag') for x in source.get('outbounds',[])}
    # Older HAOS snapshots may predate the already-provisioned panel transport.
    # Keep its credentials on Intel; render_singbox validates its public identity.
    for outbound in current.get('outbounds',[]):
        if outbound.get('tag')==render_configs.PANEL_RELAY_TAG and outbound['tag'] not in tags:
            source['outbounds'].append(outbound)
            tags.add(outbound['tag'])
    for group in current.get('outbounds',[]):
        if group.get('tag') not in ('ai-route','telegram-route') or group.get('tag') in tags:
            continue
        if group.get('type')!='selector' or not group.get('outbounds') or any(x not in tags for x in group['outbounds']):
            raise ValueError('INVALID_PORTABLE_SELECTOR')
        source['outbounds'].append(group)
        tags.add(group['tag'])
    return source


def proxy_delay(region,limit=12):
    """Milliseconds to the first answer through this exit, None if none came.
    limit is how long the caller can wait, in seconds."""
    params=urllib.parse.urlencode({'url':PROBE,'timeout':str(int(min(10,limit)*1000))})
    url=API+'/proxies/'+urllib.parse.quote(region,safe='')+'/delay?'+params
    try:
        with urllib.request.urlopen(url,timeout=min(12,limit+1)) as response:
            delay=json.load(response).get('delay')
        return delay if isinstance(delay,(int,float)) and delay>0 else None
    except (OSError,ValueError):
        return None


def saved_choice():
    try:
        value=read_json(CHOICE)
        return value if isinstance(value,dict) else {}
    except (OSError,ValueError):return {}


def seen_exit(name):
    """(milliseconds, country) of a page asked through this exit, None if none came."""
    proxy='http://127.0.0.1:%d'%render_configs.PROBE_PORTS[name]
    opener=urllib.request.build_opener(NoRedirect(),urllib.request.ProxyHandler({'http':proxy,'https':proxy}))
    started=time.monotonic()
    try:
        with opener.open(TRACE,timeout=8) as response:body=response.read(4096).decode('ascii','replace')
    except (OSError,ValueError,http.client.HTTPException):
        return None
    return (time.monotonic()-started)*1000,country(body)


def country(trace):
    """The country in a Cloudflare trace, None when it names none. Pure."""
    found=re.search(r'^loc=([A-Z]{2})$',trace,re.M)
    return found and found.group(1)


def measure(probe,names):
    """Ask through all exits at once: one silent exit must not delay the others."""
    names=sorted(names)
    with ThreadPoolExecutor(max_workers=max(1,len(names))) as pool:
        return dict(zip(names,pool.map(probe,names)))


def first_exits(groups):
    """The exits that serve while they can, without the reserves. Pure."""
    return {name for selector,names in groups.items() if selector in SELECTORS
            for name in names if name in SELECTORS[selector][0]}


def wait_exits(names,seconds=20,pause=2):
    """Until every exit answers. Right after a start the first connections are
    often refused; judged by those, a selector would go to its slow reserve."""
    until=time.monotonic()+seconds
    while True:
        # A round started near the deadline must not add a whole probe to it.
        left=max(1,until-time.monotonic())
        if all(measure(lambda name:proxy_delay(name,left),names).values()):return
        if time.monotonic()+pause>=until:return
        time.sleep(pause)


def choose_exits(groups):
    """Measure every exit once and answer for each selector of the runtime."""
    guarded=groups.get(render_configs.GUARDED_SELECTOR,[])
    plain={selector:names for selector,names in groups.items() if selector in SELECTORS}
    delays=measure(proxy_delay,{name for names in plain.values() for name in names})
    seen=measure(seen_exit,set(guarded)-{render_configs.BLOCKED})
    before=saved_choice()
    now=int(time.time()*1000)
    chosen={selector:next_exit(PLANNER,selector,before.get(selector,{}),
                {x:(delays[x],None) if delays[x] else None for x in names},SELECTORS[selector],now)
            for selector,names in plain.items()}
    if guarded:
        selector=render_configs.GUARDED_SELECTOR
        chosen[selector]=next_exit(PLANNER,selector,before.get(selector,{'name':render_configs.BLOCKED}),
            seen,render_configs.GUARDED_TIERS,now,render_configs.BLOCKED)
    return chosen


def use_exits(chosen):
    for selector,choice in chosen.items():select_region(selector,choice['name'])
    atomic_write(CHOICE,json.dumps(chosen,sort_keys=True).encode())


def wait_selector_ready():
    # The candidate may add or change a transport. Probe only after its runtime
    # is loaded, rather than rejecting it using stale pre-reload API results.
    for _ in range(10):
        try:
            with urllib.request.urlopen(API+'/proxies/'+next(iter(SELECTORS)),timeout=2) as response:
                json.load(response)
            return
        except (OSError,ValueError):
            time.sleep(.2)
    raise RuntimeError('SELECTOR_UNAVAILABLE')


def select_region(selector,name):
    url=API+'/proxies/'+selector
    with urllib.request.urlopen(url,timeout=5) as response:
        if json.load(response).get('now')==name:return
    body=json.dumps({'name':name}).encode()
    req=urllib.request.Request(url,data=body,method='PUT',headers={'Content-Type':'application/json'})
    with urllib.request.urlopen(req,timeout=5) as response:
        if response.status not in (200,204):raise RuntimeError('SELECTOR_REJECTED')
    with urllib.request.urlopen(url,timeout=5) as response:
        if json.load(response).get('now')!=name:raise RuntimeError('SELECTOR_READBACK_FAILED')


def atomic_write(path,data):
    fd,name=tempfile.mkstemp(prefix='.panel-sync-',dir=str(path.parent))
    try:
        os.fchmod(fd,0o600)
        with os.fdopen(fd,'wb') as f:
            f.write(data);f.flush();os.fsync(f.fileno())
        os.replace(name,path)
    except BaseException:
        try:os.unlink(name)
        except OSError:pass
        raise


def restart():
    subprocess.run(['/bin/launchctl','kickstart','-k',SERVICE],check=True,
                   stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=15)


def proxy_ready():
    command=['/usr/bin/curl','--noproxy','','--proxy','http://127.0.0.1:23128',
             '-sS','--connect-timeout','10','--max-time','15','-o','/dev/null',
             '-w','%{http_code}','https://cdn.platform.openai.com/deployments/chatkit/chatkit.js']
    try:
        p=subprocess.run(command,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=18)
        return p.returncode==0 and p.stdout==b'200'
    except (OSError,subprocess.TimeoutExpired):return False


def sync_once():
    with SYNC_LOCK.open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        if PENDING.exists():raise RuntimeError('PENDING_RECONCILIATION')
        old=CONFIG.read_bytes()
        current=json.loads(old)
        policy=fetch_policy(read_json(DNS_CONFIG))
        try:
            source=fetch_haos_transport(); transport='haos'
        except (OSError,ValueError,subprocess.SubprocessError):
            source=current; transport='last-known-good'
        source=preserve_portable_groups(source,current)
        desired=render_configs.render_singbox(source,policy)
        groups={x['tag']:x['outbounds'] for x in desired['outbounds'] if x.get('tag') in (*SELECTORS,render_configs.GUARDED_SELECTOR)}
        changed=desired!=current
        chosen={}
        if changed:
            data=(json.dumps(desired,ensure_ascii=False,indent=2,sort_keys=True)+'\n').encode()
            fd,stage=tempfile.mkstemp(prefix='.panel-candidate-',dir=str(CONFIG.parent))
            try:
                os.fchmod(fd,0o600)
                with os.fdopen(fd,'wb') as f:f.write(data);f.flush();os.fsync(f.fileno())
                result=subprocess.run([str(BINARY),'check','-c',stage],stdout=subprocess.DEVNULL,
                                      stderr=subprocess.DEVNULL,timeout=15)
                if result.returncode:raise RuntimeError('CANDIDATE_INVALID')
                if CONFIG.read_bytes()!=old:raise RuntimeError('CONFIG_CHANGED_CONCURRENTLY')
                atomic_write(CONFIG.with_name('singbox.before-panel-policy.json'),old)
                receipt={'old_sha256':hashlib.sha256(old).hexdigest(),
                         'new_sha256':hashlib.sha256(data).hexdigest(),
                         'state':'submitted_or_unknown'}
                atomic_write(PENDING,json.dumps(receipt,sort_keys=True).encode())
                os.replace(stage,CONFIG)
                try:
                    restart()
                    if groups:
                        wait_selector_ready()
                        wait_exits(first_exits(groups))
                        chosen=choose_exits(groups)
                        use_exits(chosen)
                    if not proxy_ready():raise RuntimeError('POST_RESTART_CANARY_FAILED')
                    PENDING.unlink()
                except subprocess.TimeoutExpired:
                    # launchctl may have submitted the restart: never replay an
                    # ambiguous mutation. The receipt blocks later timer runs.
                    raise
                except Exception:
                    atomic_write(CONFIG,old)
                    restart()
                    if not proxy_ready():raise RuntimeError('ROLLBACK_CANARY_FAILED')
                    PENDING.unlink()
                    raise
            finally:
                try:os.unlink(stage)
                except FileNotFoundError:pass
        elif groups:
            chosen=choose_exits(groups)
            use_exits(chosen)
        return {'ok':True,'changed':changed,'transport':transport,
                'selected':{selector:choice['name'] for selector,choice in chosen.items()}}


def main():
    try:
        print(json.dumps(sync_once(),sort_keys=True))
    except Exception as exc:
        # Exception text may carry URLs or tokens; publish a class only.
        print(json.dumps({'ok':False,'error_type':type(exc).__name__},sort_keys=True))
        raise SystemExit(1)

if __name__=='__main__':main()
