import base64, json, pathlib, shutil, subprocess, sys, tempfile, unittest, yaml
ROOT=pathlib.Path(__file__).resolve().parent
# Deliberately fictional 32-byte values, not provisioned credentials.
def pub(n): return 'ssh-ed25519 '+base64.b64encode(b'\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20'+bytes([n])*32).decode()
def inventory(): return {'namespace':'fixture-relay','image':'example.invalid/relay@sha256:'+'1'*64,'device_host_key_secret':'fixture-device-host','admin_host_key_secret':'fixture-admin-host','devices':[{'user':'dev-a','port':22001,'public_key':pub(1)},{'user':'dev-b','port':22002,'public_key':pub(2)}],'admin_public_key':pub(3)}
def render(spec):
 return subprocess.run([sys.executable,'-B',str(ROOT/'render.py')],input=json.dumps(spec),capture_output=True,text=True,timeout=5)
class Relay(unittest.TestCase):
 def test_exact_isolated_manifest_and_forwarding(self):
  p=render(inventory()); self.assertEqual(p.returncode,0,p.stderr); docs=list(yaml.safe_load_all(p.stdout)); self.assertEqual({d['kind'] for d in docs},{'ConfigMap','Deployment','NetworkPolicy'}); cfg=next(d['data'] for d in docs if d['kind']=='ConfigMap'); device=cfg['device.conf']; admin=cfg['admin.conf']; self.assertIn('AllowUsers dev-a dev-b',device); self.assertIn('Match User dev-a\n    PermitListen 127.0.0.1:22001',device); self.assertIn('Match User dev-b\n    PermitListen 127.0.0.1:22002',device); self.assertIn('AllowTcpForwarding remote',device); self.assertIn('AllowTcpForwarding local',admin); self.assertIn('ListenAddress 127.0.0.1:2223',admin); self.assertIn('PermitOpen 127.0.0.1:22001 127.0.0.1:22002',admin); self.assertIn('PermitListen none',admin)
  for c in [device,admin]:
   for v in ['GatewayPorts no','AllowAgentForwarding no','AllowStreamLocalForwarding no','X11Forwarding no','PermitTunnel no','MaxSessions 0','PasswordAuthentication no','KbdInteractiveAuthentication no','AuthenticationMethods publickey','PermitTTY no','PermitUserRC no','PermitUserEnvironment no']: self.assertIn(v,c)
  self.assertIn('restrict,port-forwarding,permitlisten="127.0.0.1:22001" ',cfg['dev-a']); self.assertNotIn('22002',cfg['dev-a'].split(' ssh-ed25519')[0]); self.assertIn('permitopen="127.0.0.1:22001",permitopen="127.0.0.1:22002"',cfg['relay-admin']); self.assertNotEqual(cfg['dev-a'],cfg['dev-b'])
  dep=next(d for d in docs if d['kind']=='Deployment'); pod=dep['spec']['template']['spec']; self.assertEqual(dep['spec']['replicas'],1); self.assertEqual(dep['spec']['strategy']['type'],'Recreate'); self.assertFalse(pod['hostNetwork']); self.assertFalse(pod['automountServiceAccountToken']); self.assertEqual(len(pod['containers']),2); self.assertFalse(any('hostPort' in port for c in pod['containers'] for port in c.get('ports',[]))); self.assertEqual({v['secret']['secretName'] for v in pod['volumes'] if 'secret' in v},{'fixture-device-host','fixture-admin-host'}); self.assertEqual(next(d for d in docs if d['kind']=='NetworkPolicy')['spec']['ingress'],[])
 def test_invalid_or_shared_identity_fails_closed(self):
  for edit in [lambda x:x.update(image='latest'),lambda x:x['devices'][1].update(port=22001),lambda x:x['devices'][1].update(public_key=x['devices'][0]['public_key']),lambda x:x.update(admin_public_key=x['devices'][0]['public_key']),lambda x:x['devices'][0].update(user='dev-a\nPermitTTY yes'),lambda x:x['devices'][0].update(port=22),lambda x:x.update(admin_host_key_secret=x['device_host_key_secret']),lambda x:x['devices'][0].update(public_key='CHANGE_ME'),lambda x:x.update(public_endpoint='anything')]:
   value=inventory(); edit(value); p=render(value); self.assertNotEqual(p.returncode,0); self.assertEqual(p.stdout,'')
 @unittest.skipUnless(pathlib.Path('/usr/sbin/sshd').is_file() and shutil.which('ssh-keygen') and pathlib.Path('/run/sshd').is_dir(),'local sshd parser prerequisites unavailable')
 def test_actual_sshd_effective_config_zero_sockets(self):
  p=render(inventory()); self.assertEqual(p.returncode,0,p.stderr); cfg=next(d['data'] for d in yaml.safe_load_all(p.stdout) if d['kind']=='ConfigMap')
  # Disposable, never-authorized synthetic host key only for sshd -T.
  # No actual host key, server config, listener or network is consulted.
  with tempfile.TemporaryDirectory() as td:
   key=pathlib.Path(td)/'fixture'; subprocess.run(['ssh-keygen','-q','-t','ed25519','-N','','-f',str(key)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
   for role,user,port,target in [('device','dev-a',2222,'127.0.0.1:22001'),('device','dev-b',2222,'127.0.0.1:22002'),('admin','relay-admin',2223,'127.0.0.1:22001 127.0.0.1:22002')]:
    conf=pathlib.Path(td)/'fixture.conf'; conf.write_text(cfg[role+'.conf'].replace('/hostkeys/ssh_host_ed25519_key',str(key)))
    q=subprocess.run(['/usr/sbin/sshd','-T','-f',str(conf),'-C',f'user={user},host=fixture.invalid,addr=192.0.2.1,laddr=192.0.2.2,lport={port}'],capture_output=True,text=True,timeout=5)
    self.assertEqual(q.returncode,0,q.stderr); fields=dict(line.split(' ',1) for line in q.stdout.splitlines() if ' ' in line)
    self.assertEqual(fields['allowtcpforwarding'],'remote' if role=='device' else 'local'); self.assertEqual(fields['permitlisten'],target if role=='device' else 'none'); self.assertEqual(fields['permitopen'],'none' if role=='device' else target)
    for keyname,value in [('maxsessions','0'),('gatewayports','no'),('allowagentforwarding','no'),('allowstreamlocalforwarding','no'),('passwordauthentication','no'),('kbdinteractiveauthentication','no'),('permittty','no')]: self.assertEqual(fields[keyname],value)
if __name__=='__main__': unittest.main()
