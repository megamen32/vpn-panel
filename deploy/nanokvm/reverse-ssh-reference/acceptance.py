#!/usr/bin/env python3
"""Rootless disposable namespace acceptance; never run inside host network."""
import os, pathlib, signal, socket, subprocess, sys, tempfile, time, threading
ROOT=pathlib.Path(__file__).resolve().parent

def command(args,**kw): return subprocess.run(args,check=True,timeout=10,**kw)
def own_range(path,owner,uid):
    with open(path) as f:
        for row in f:
            who,start,count=row.strip().split(':')
            if who in (owner,str(uid)) and int(count)>=1024: return int(start)
    raise RuntimeError('No sufficient existing subordinate ID allocation')

def outer():
    if os.getuid()==0: raise RuntimeError('refuse host root; rootless namespace only')
    import pwd
    owner=pwd.getpwuid(os.getuid()).pw_name
    u=own_range('/etc/subuid',owner,os.getuid()); g=own_range('/etc/subgid',owner,os.getgid())
    host_net=os.readlink('/proc/self/ns/net'); host_mnt=os.readlink('/proc/self/ns/mnt')
    with tempfile.TemporaryDirectory(prefix='nanokvm-ssh-acceptance-') as td:
        p=subprocess.Popen(['unshare','--user','--mount','--net','--propagation','unchanged','sh','-c','echo ready; read token; [ "$token" = go ] || exit 1; exec python3 -B "$1" --inside "$2" "$3" "$4"','test',str(pathlib.Path(__file__).resolve()),td,host_net,host_mnt],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
        try:
            if p.stdout.readline().strip()!='ready': raise RuntimeError('isolated user/mount/net namespace unavailable')
            for binary,start,ownid in [('newuidmap',u,os.getuid()),('newgidmap',g,os.getgid())]:
                q=subprocess.run([binary,str(p.pid),'0',str(ownid),'1','1',str(start),'1024'],capture_output=True,text=True,timeout=5)
                if q.returncode: raise RuntimeError(f'{binary} denied existing subordinate mapping')
            p.stdin.write('go\n');p.stdin.flush();out,err=p.communicate(timeout=50)
            if out: print(out,end='')
            if err: print(err,end='',file=sys.stderr)
            if p.returncode: raise RuntimeError(f'isolated acceptance exited {p.returncode}')
        finally:
            if p.poll() is None: p.terminate();p.wait(timeout=5)

def wait_for(predicate, seconds=8):
    end=time.monotonic()+seconds
    while time.monotonic()<end:
        if predicate(): return
        time.sleep(.1)
    raise AssertionError('condition did not become true in time')

def listening(port,address):
    q=subprocess.run(['ss','-H','-ltn'],check=True,capture_output=True,text=True,timeout=3)
    return any(len(line.split())>=4 and line.split()[3]==f'{address}:{port}' for line in q.stdout.splitlines())

def inside(td,host_net,host_mnt):
    # Nothing below (not even loopback setup or bind mounts) is executed on
    # the host namespace. Mapping and namespace provenance are mandatory.
    if os.getuid()!=0 or os.readlink('/proc/self/ns/net')==host_net or os.readlink('/proc/self/ns/mnt')==host_mnt: raise RuntimeError('isolation not established')
    if len(pathlib.Path('/proc/self/uid_map').read_text().splitlines())<2 or pathlib.Path('/proc/self/setgroups').read_text().strip()!='allow': raise RuntimeError('distinct synthetic users unavailable')
    root=pathlib.Path(td); root.chmod(0o755)
    command(['mount','--make-rprivate','/'])
    command(['ip','link','set','lo','up'])
    interfaces=subprocess.check_output(['ip','-o','link','show'],text=True).splitlines()
    if len(interfaces)!=1 or ': lo:' not in interfaces[0] or subprocess.check_output(['ip','route','show','default'],text=True).strip(): raise RuntimeError('namespace has non-loopback network')
    # Synthetic key generation and validated image preparation follow before
    # any listener. Bind generated identity files in private mount namespace.
    privsep=root/'privsep';privsep.mkdir(mode=0o755); command(['mount','--bind',str(privsep),'/run/sshd'])
    # All keys are invented disposable test material and never leave namespace.
    keys=root/'keys';keys.mkdir(mode=0o700)
    def key(name):
        p=keys/name;command(['ssh-keygen','-q','-t','ed25519','-C','fixture','-N','','-f',str(p)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL); return p
    def public(p):return ' '.join(p.with_suffix(p.suffix+'.pub').read_text().split()[:2])
    dev_a,dev_b,admin,hdev,hadm=[key(n) for n in ('dev-a','dev-b','admin','host-device','host-admin')]
    sys.path.insert(0,str(ROOT/'relay'));import render
    spec={'namespace':'fixture','image':'example.invalid/fixture@sha256:'+'1'*64,'device_host_key_secret':'fixture-device-host','admin_host_key_secret':'fixture-admin-host','devices':[{'user':'dev-a','port':22001,'public_key':public(dev_a)},{'user':'dev-b','port':22002,'public_key':public(dev_b)}],'admin_public_key':public(admin)}
    import entrypoint, json
    config=render.configs(render.validate(spec),spec['admin_public_key'])
    source=root/'inventory';source.mkdir(mode=0o755);prepared=root/'prepared';prepared.mkdir(mode=0o755)
    for name,value in {**config,'inventory.json':json.dumps(spec,sort_keys=True,separators=(',',':'))}.items():
        p=source/name;p.write_text(value);p.chmod(0o444)
    auth=prepared/'relay'
    # Only rootless synthetic home path differs from production /relay;
    # exact image preparation function, account IDs, key modes and config.
    entrypoint.prepare(source,prepared,74,74,fixture_home=str(auth))
    for name in ('passwd','group','shadow','nsswitch.conf'):
        command(['mount','--bind',str(prepared/'nss'/name),'/etc/'+name])
    for p in auth.iterdir():entrypoint.root_file(p,0o644,auth)
    print('PASS validated image inventory generated synthetic identities and root-owned keys',flush=True)
    processes=[]; logs=[]
    signal.signal(signal.SIGTERM,lambda signum,frame: (_ for _ in ()).throw(KeyboardInterrupt()))
    # Isolated TCP echo target replaces real NanoKVM SSH, verifies byte path.
    server=socket.socket();server.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);server.bind(('127.0.0.1',22));server.listen(8);server.settimeout(.2);done=threading.Event()
    def echo():
        while not done.is_set():
            try: conn,_=server.accept()
            except socket.timeout: continue
            except OSError: break
            with conn:
                conn.settimeout(2)
                try:
                    data=conn.recv(1024)
                    if data:conn.sendall(data)
                except OSError: pass
    threading.Thread(target=echo,daemon=True).start()
    try:
        for role,hkey,port,address in [('device',hdev,2222,'0.0.0.0'),('admin',hadm,2223,'127.0.0.1')]:
            path=root/(role+'.conf');path.write_text(config[role+'.conf'].replace('/hostkeys/ssh_host_ed25519_key',str(hkey)).replace('/relay/%u',str(auth/'%u')).replace('/run/sshd/sshd.pid',str(root/(role+'.pid'))))
            command(['/usr/sbin/sshd','-t','-f',str(path)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            log=open(root/(role+'.log'),'w+');logs.append(log)
            p=subprocess.Popen(['/usr/sbin/sshd','-D','-e','-f',str(path)],stdout=log,stderr=log,start_new_session=True); processes.append(p)
            wait_for(lambda: listening(port,address) or p.poll() is not None)
            if p.poll() is not None: raise RuntimeError(f'{role} sshd failed to start (synthetic fixture)')
        known=root/'known_hosts';known.write_text(f'[127.0.0.1]:2222 {public(hdev)}\n[127.0.0.1]:2223 {public(hadm)}\n');known.chmod(0o600)
        def ssh(keypath,user,port,*args,remote=(),timeout=5,data=None):
            argv=['ssh','-F','/dev/null','-T','-o','BatchMode=yes','-o','IdentitiesOnly=yes','-o','IdentityAgent=none','-o','StrictHostKeyChecking=yes','-o',f'UserKnownHostsFile={known}','-o','GlobalKnownHostsFile=/dev/null','-o','ExitOnForwardFailure=yes','-o','ConnectTimeout=3','-i',str(keypath),'-p',str(port),*args,'--',f'{user}@127.0.0.1',*remote]
            return subprocess.run(argv,input=data,capture_output=True,timeout=timeout)
        def refuse(desc,*a,**kw):
            q=ssh(*a,**kw); message=q.stderr.decode(errors='replace'); assert q.returncode!=0,desc
            expected=('Permission denied' if 'key cannot' in desc else 'remote port forwarding failed' if 'cross-port' in desc or 'wildcard' in desc or 'remote forwarding' in desc else 'open failed')
            assert expected.lower() in message.lower(),(desc,message); print('PASS '+desc,flush=True)
        # Cross-device claim on an unoccupied port: fails for policy, not collision.
        refuse('device cross-port refused',dev_a,'dev-a',2222,'-N','-R','127.0.0.1:22002:127.0.0.1:22')
        refuse('device B cross-port refused',dev_b,'dev-b',2222,'-N','-R','127.0.0.1:22001:127.0.0.1:22')
        refuse('device wildcard refused',dev_a,'dev-a',2222,'-N','-R','0.0.0.0:22001:127.0.0.1:22')
        refuse('device shell refused',dev_a,'dev-a',2222,remote=('echo','forbidden'))
        refuse('device local forwarding refused',dev_a,'dev-a',2222,'-W','127.0.0.1:22',data=b'fixture')
        refuse('device key cannot enter admin',dev_a,'relay-admin',2223,'-W','127.0.0.1:22001',data=b'fixture')
        refuse('admin key cannot enter device',admin,'dev-a',2222,'-N','-R','127.0.0.1:22001:127.0.0.1:22')
        refuse('admin shell refused',admin,'relay-admin',2223,remote=('echo','forbidden'))
        refuse('admin unassigned local port refused',admin,'relay-admin',2223,'-W','127.0.0.1:22',data=b'fixture')
        refuse('admin remote forwarding refused',admin,'relay-admin',2223,'-N','-R','127.0.0.1:22005:127.0.0.1:22')
        def start_client(name,keypath,port):
            client=root/name;client.mkdir(mode=0o700);(client/'device_key').write_bytes(keypath.read_bytes());(client/'device_key').chmod(0o600);(client/'known_hosts').write_text(known.read_text());(client/'known_hosts').chmod(0o600)
            (client/'tunnel.conf').write_text(f'SERVER_HOST=127.0.0.1\nSERVER_PORT=2222\nSERVER_USER={name}\nREMOTE_PORT={port}\n')
            sup=subprocess.Popen(['sh','-c','. "$1"; read_config "$2/tunnel.conf" || exit 1; supervise /usr/bin/ssh "$2"','test',str(ROOT/'client'/'supervisor.sh'),str(client)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,start_new_session=True);processes.append(sup)
            wait_for(lambda:listening(port,'127.0.0.1'))
            assert not listening(port,'0.0.0.0') and not listening(port,'*') and not listening(port,'[::]')
            return sup
        sup=start_client('dev-a',dev_a,22001); sup_b=start_client('dev-b',dev_b,22002)
        def admin_echo(port):
            q=ssh(admin,'relay-admin',2223,'-W',f'127.0.0.1:{port}',data=b'fixture-through-reverse');assert q.returncode==0 and q.stdout==b'fixture-through-reverse',(q.returncode,q.stderr.decode(errors='replace'))
        admin_echo(22001);admin_echo(22002);print('PASS actual admin byte path through both assigned reverse loopback listeners',flush=True)
        # Kill only the exact child of the synthetic supervisor, after checking
        # its executable identity; no process search or external PID.
        children=pathlib.Path(f'/proc/{sup.pid}/task/{sup.pid}/children').read_text().split();assert len(children)==1
        child=int(children[0]);assert os.path.realpath(f'/proc/{child}/exe')==os.path.realpath('/usr/bin/ssh');os.kill(child,signal.SIGTERM)
        wait_for(lambda:not listening(22001,'127.0.0.1'),seconds=3);wait_for(lambda:listening(22001,'127.0.0.1'),seconds=8);admin_echo(22001);admin_echo(22002);print('PASS actual disconnect and reconnect',flush=True)
        sup.terminate();sup.wait(timeout=3);wait_for(lambda:not listening(22001,'127.0.0.1'),seconds=3);assert listening(22002,'127.0.0.1'); sup_b.terminate();sup_b.wait(timeout=3);wait_for(lambda:not listening(22002,'127.0.0.1'),seconds=3);print('PASS stop removed each reverse listener without stopping other device',flush=True)
    except BaseException:
        for log in logs:
            log.flush(); log.seek(0); print('synthetic sshd diagnostic:',log.read()[-1500:],file=sys.stderr)
        raise
    finally:
        done.set();server.close()
        for p in reversed(processes):
            if p.poll() is None:
                try:os.killpg(p.pid,signal.SIGTERM)
                except ProcessLookupError:pass
                try:p.wait(timeout=3)
                except subprocess.TimeoutExpired:os.killpg(p.pid,signal.SIGKILL);p.wait(timeout=3)
        for log in logs:log.close()
if __name__=='__main__':
    if len(sys.argv)==5 and sys.argv[1]=='--inside': inside(*sys.argv[2:])
    elif len(sys.argv)==1: outer()
    else: raise SystemExit('invalid arguments')
