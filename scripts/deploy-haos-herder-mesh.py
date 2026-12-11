"""Four owner-cookie Herder routes: finite HAProxy validation/reload, no image rebuild."""
import base64
import hashlib
import json
import pathlib
import subprocess
import sys

root = pathlib.Path(__file__).resolve().parents[1]
mode = sys.argv[1] if len(sys.argv) == 2 else '--dry-run'
if mode not in ('--dry-run', '--apply'):
    raise SystemExit('Use --dry-run or --apply')
config_path = root / 'deploy/haos/recovery-haproxy/haproxy.cfg'
config = config_path.read_bytes()
# Preserve the infrastructure-owned production web placement on config-only deploys.
portable_owner = pathlib.Path('/home/vpnuser/ServersAdministartion/nginx-dev')
portable_policy = portable_owner / 'portable-placement.json'
if portable_policy.is_file():
    import importlib.util
    spec = importlib.util.spec_from_file_location('portable_web_owner', portable_owner / 'tools/portable_routes.py')
    owner = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(owner)
    web_policy = json.loads(portable_policy.read_text())
    topology = json.loads((root / 'deploy/public-ingress/topology.json').read_text())
    config = owner.merge_routes(config.decode(), owner.route_blocks(web_policy, topology)).encode()

assert len(config) < 65536
hosts = ('agent44', 'agent88', 'agent-mac-mini', 'agent-mac-m1')
for host in hosts:
    assert (host + '.example.com').encode() in config
if mode == '--apply':
    for name in ('scripts/deploy-haos-herder-mesh.py', 'scripts/deploy-haos-recovery.sh',
                 'scripts/render-public-ingress.mjs', 'deploy/public-ingress/topology.json',
                 'deploy/haos/recovery-haproxy/haproxy.cfg'):
        published = subprocess.check_output(['git', 'show', 'origin/main:' + name], cwd=root, timeout=5)
        assert published == (root / name).read_bytes(), 'unpublished deployment input'
certs = {}
for host in hosts:
    path = pathlib.Path('/etc/letsencrypt/live') / (host + '.example.com')
    pem = subprocess.check_output(['sudo', '-n', 'cat', str(path / 'fullchain.pem'), str(path / 'privkey.pem')], timeout=5)
    assert 0 < len(pem) < 65536
    certs[host + '.example.com'] = base64.b64encode(pem).decode()
packet = {'certs': certs, 'config': base64.b64encode(config).decode(), 'sha': hashlib.sha256(config).hexdigest(),
          'mode': mode, 'before': 'b788085e35da0fd07a8d9603c9c580b88f00a1c79895748592303d1a90cd9374'}
remote = r'''
import base64,hashlib,json,os,pathlib,subprocess,sys,time,signal
p=json.load(sys.stdin)
container='app_local_bezrabotnyi_recovery_haproxy'
deadline=time.monotonic()+50
def expired(*_):raise TimeoutError('remote config transaction deadline')
signal.signal(signal.SIGALRM,expired);signal.setitimer(signal.ITIMER_REAL,50)
def run(args,seconds=10,check=True):
 remaining=deadline-time.monotonic()
 if remaining<=0:raise TimeoutError('remote cleanup deadline')
 return subprocess.run(args,capture_output=True,text=True,timeout=min(seconds,remaining),check=check)
def inside(*args,seconds=10,check=True):
 return run(['docker','exec',container,*args],seconds,check)
info=json.loads(run(['docker','inspect',container]).stdout)[0]
assert info['State']['Running'] and info['HostConfig']['NetworkMode']=='bridge'
assert any(v['HostIp']=='0.0.0.0' and v['HostPort']=='8443' for v in info['NetworkSettings']['Ports'].get('8443/tcp',[])), 'existing recovery TLS publication required'
available=int(next(l.split()[1] for l in pathlib.Path('/proc/meminfo').read_text().splitlines() if l.startswith('MemAvailable:')))*1024
assert available>640*1024**2,'preserve HAOS512MiB plus bounded validator128MiB'
current=inside('sha256sum','/data/haproxy.cfg').stdout.split()[0]
assert current in (p['before'],p['sha']),'foreign recovery configuration changed'
if current==p['sha']:
 for host,encoded in p['certs'].items():assert inside('sha256sum','/data/certs/'+host+'.pem').stdout.split()[0]==hashlib.sha256(base64.b64decode(encoded)).hexdigest(), 'installed TLS certificate mismatch'
 print(json.dumps({'status':'already_current','config_sha':current,'reloaded':False}));sys.exit(0)
generation=inside('sh','-c',"for p in $(pgrep -x haproxy); do printf '%s ' $p; awk '{print $4,$22}' /proc/$p/stat; done").stdout.splitlines()
rows=[list(map(int,l.split())) for l in generation];ids={r[0] for r in rows};masters=[r for r in rows if r[1] not in ids]
assert len(masters)==1,'one existing HAProxy master required'
pid,_,started=masters[0]
command=inside('cat','/proc/'+str(pid)+'/cmdline').stdout
argv=command.rstrip('\x00').split('\x00')
assert argv.pop(0)=='haproxy' and inside('readlink','/proc/'+str(pid)+'/exe').stdout.strip()=='/usr/sbin/haproxy'
flags=[];files=[]
while argv:
 value=argv.pop(0)
 if value in ('-W','-db'):flags.append(value)
 elif value=='-f':files.append(argv.pop(0))
 elif value=='-sf':
  count=0
  while argv and argv[0].isdecimal():argv.pop(0);count+=1
  assert 1<=count<=16
 elif value=='-x':
  socket=argv.pop(0);assert socket.startswith('sockpair@') and socket[9:].isdecimal()
 else:raise AssertionError('unknown existing master argument')
assert sorted(flags)==['-W','-db'] and files==['/data/haproxy.cfg','/data/router-users.cfg']
lock='/data/.herder-mesh-config-lock'
inside('mkdir',lock)
stage=lock+'/candidate.cfg';backup=lock+'/before.cfg';swapped=False;cert_changed=False;successful=False;rollback_complete=False;old_certs={};new_certs={}
def restore():
 for host,existed in old_certs.items():
  if existed:inside('sh','-c','cp "$1" "$2" && cmp -s "$1" "$2"','sh',lock+'/'+host+'.before.pem','/data/certs/'+host+'.pem',seconds=3)
  else:inside('sh','-c','rm -f "$1" && test ! -e "$1"','sh','/data/certs/'+host+'.pem',seconds=3)
 if swapped:
  inside('sh','-c','cp "$1" "$2" && cmp -s "$1" "$2"','sh',backup,'/data/haproxy.cfg',seconds=3)
  inside('kill','-USR2',str(pid),seconds=3)
try:
 config=base64.b64decode(p['config']);assert hashlib.sha256(config).hexdigest()==p['sha']
 # Input remains configuration, never a shell command or a credential.
 result=subprocess.run(['docker','exec','-i',container,'sh','-c','umask 077; cat > "$1"','sh',stage],input=config,capture_output=True,timeout=10);assert result.returncode==0
 assert inside('sha256sum',stage).stdout.split()[0]==p['sha']
 inside('sh','-c','ulimit -v 131072; ulimit -t 10; timeout 10 haproxy -c -f "$1" -f /data/router-users.cfg','sh',stage)
 assert sorted(p['certs'])==sorted(h+'.example.com' for h in ['agent44','agent88','agent-mac-mini','agent-mac-m1'])
 for host,encoded in p['certs'].items():
  pem=base64.b64decode(encoded);assert 0<len(pem)<65536
  dest=lock+'/'+host+'.pem'
  result=subprocess.run(['docker','exec','-i',container,'sh','-c','umask 077; cat > "$1"','sh',dest],input=pem,capture_output=True,timeout=min(3,deadline-time.monotonic()));assert result.returncode==0
  inside('openssl','x509','-in',dest,'-noout','-checkhost',host)
  inside('openssl','x509','-in',dest,'-noout','-checkend','86400')
  new_certs[host]=dest
 assert inside('sha256sum','/data/haproxy.cfg').stdout.split()[0]==p['before']
 assert int(inside('sh','-c',"awk '{print $22}' /proc/"+str(pid)+"/stat").stdout)==started
 if p['mode']=='--apply':
  # Preserve an immutable rollback outside the transient lock.
  rollback='/data/haproxy-herder-before-'+p['sha'][:12]+'.cfg'
  prior=inside('test','-e',rollback,check=False)
  assert prior.returncode in (0,1)
  if prior.returncode==0:assert inside('sha256sum',rollback).stdout.split()[0]==p['before'],'existing rollback differs'
  inside('cp','/data/haproxy.cfg',backup)
  if prior.returncode==1:inside('cp',backup,rollback)
  for host,dest in new_certs.items():
   existed=inside('test','-f','/data/certs/'+host+'.pem',check=False).returncode==0;old_certs[host]=existed
   if existed:inside('cp','/data/certs/'+host+'.pem',lock+'/'+host+'.before.pem',seconds=3)
  cert_changed=True
  for host,dest in new_certs.items():inside('cp',dest,'/data/certs/'+host+'.pem',seconds=3)
  swapped=True # Replacement may complete even if its command receipt is lost.
  inside('mv',stage,'/data/haproxy.cfg')
  inside('kill','-USR2',str(pid),seconds=3)
  # The signal acknowledgement precedes the new worker accepting sockets.
  ready_until=min(deadline,time.monotonic()+8)
  while True:
   stats=inside('curl','--noproxy','*','--silent','--show-error','--max-time','1','http://127.0.0.1:8404/stats;csv',seconds=2).stdout
   if all(('be_owner_'+n+',BACKEND,') in stats for n in ['herder44','herder88','herder_mini','herder_m1']):break
   if time.monotonic()>=ready_until:raise TimeoutError('new recovery worker config was not observed')
   time.sleep(.1)
  # Real TLS routes must reject unauthenticated reads on the native peers.
  for host in ['agent44','agent88','agent-mac-mini']:
   status=inside('curl','--noproxy','*','--silent','--show-error','--max-time','8','--resolve',host+'.example.com:8443:127.0.0.1','-o','/dev/null','-w','%{http_code}', 'https://'+host+'.example.com:8443/api/fleet/access').stdout
   assert status=='401','native owner guard/TLS route failed: '+host+':'+status
  assert inside('sha256sum','/data/haproxy.cfg').stdout.split()[0]==p['sha']
  assert int(inside('sh','-c',"awk '{print $22}' /proc/"+str(pid)+"/stat").stdout)==started
 successful=True
 print(json.dumps({'status':'validated' if p['mode']=='--dry-run' else 'installed','config_sha':p['sha'],'master_pid':pid,'master_start':started,'host_available':available,'reloaded':swapped,'image_rebuilt':False,'nginx_auth_public_map_changed':False,'own_herder_tls_synced':cert_changed,'m1_offline_accepted':False}))
except Exception:
 signal.setitimer(signal.ITIMER_REAL,0);deadline=time.monotonic()+24
 if swapped or cert_changed:
  restore();rollback_complete=True
 raise
finally:
 signal.setitimer(signal.ITIMER_REAL,0)
 if deadline-time.monotonic()>24:deadline=time.monotonic()+24
 # Uncertain rollback retains every backup and the lock for recovery.
 if (not swapped and not cert_changed) or successful or rollback_complete:
  cleanup=[stage,backup]+[lock+'/'+host+suffix for host in p['certs'] for suffix in ['.pem','.before.pem']]
  inside('rm','-f',*cleanup,seconds=3,check=False);inside('rmdir',lock,seconds=3,check=False)
'''
# Reuse the existing HAOS SSH add-on; all operator calls and the whole transaction are finite.
command = ['ssh', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes', '-o', 'ConnectTimeout=5',
           '-p', '2228', 'root@10.77.0.12', 'python3', '-I', '-S', '-B', '-c',
           "'" + remote.replace("'", "'\"'\"'") + "'"]
result = subprocess.run(command, input=json.dumps(packet), text=True, capture_output=True, timeout=90)
if result.returncode:
    # No credential values were captured; only bounded validation/traceback diagnostics.
    print(result.stderr[-4096:], file=sys.stderr)
    raise SystemExit(result.returncode)
receipt = json.loads(result.stdout)
directory = root / '.tmp/herder-mesh-ingress-20261010'
directory.mkdir(parents=True, exist_ok=True)
(directory / ('config-only-' + mode[2:] + '.json')).write_text(json.dumps(receipt, indent=2))
print(json.dumps(receipt))
