"""Exact router helper, isolated UCI/health mocks; no network or live firewall."""
import importlib.util,json,os,subprocess,tempfile,unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
SCRIPT=ROOT/'deploy/router/transparent-smart-edge/public-ingress-failover.sh'
MOCK=r'''
import json,os,sys
from pathlib import Path
r=Path(os.environ['PUBLIC_TEST_ROOT']);cmd,*a=sys.argv[1:];a=[x for x in a if x!='-q']
p=r/'pending';c=r/'config'
with (r/'calls').open('a') as f:f.write(json.dumps([cmd,*a])+'\n')
if cmd=='probe':sys.exit(0 if json.loads((r/'health').read_text())[a[0]] else 1)
if cmd=='fw4':
 fail=r/('fail-'+a[0])
 if fail.exists():fail.unlink();sys.exit(1)
 sys.exit(0)
d=json.loads((p if p.exists() else c).read_text())
op=a[0]
if op=='changes':
 if p.exists():print('staged')
elif op=='show':
 for k,v in d.items():print(k+"='"+str(v)+"'")
elif op=='get':
 if a[1] not in d:sys.exit(1)
 print(d[a[1]])
elif op=='set':
 k,v=a[1].split('=',1);d[k]=v;p.write_text(json.dumps(d))
elif op=='commit':
 if p.exists():c.write_text(p.read_text());p.unlink()
else:sys.exit(2)
'''
class FailoverTest(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.r=Path(self.tmp.name);(self.r/'bin').mkdir();(self.r/'mock.py').write_text(MOCK)
  self.original={'firewall.@redirect[0].name':'srv100_http','firewall.@redirect[0].dest_ip':'10.77.0.11','firewall.@redirect[0].dest_port':'80','firewall.@redirect[1].name':'srv100_https','firewall.@redirect[1].dest_ip':'10.77.0.11','firewall.@redirect[1].dest_port':'443','firewall.lan_other.dest_ip':'10.77.0.40'}
  (self.r/'config').write_text(json.dumps(self.original));self.health(True,True)
  for name in ['uci','fw4','probe']:
   p=self.r/'bin'/name;p.write_text('#!/bin/sh\nexec python3 "$PUBLIC_TEST_ROOT/mock.py" '+name+' "$@"\n');p.chmod(0o700)
  self.env={**os.environ,'PATH':str(self.r/'bin')+':'+os.environ['PATH'],'PUBLIC_TEST_ROOT':str(self.r),'PUBLIC_INGRESS_STATE_DIR':str(self.r/'state'),'PUBLIC_INGRESS_BACKUP_ROOT':str(self.r/'backup'),'PUBLIC_INGRESS_PROBE_COMMAND':str(self.r/'bin/probe')}
 def health(self,a,b):(self.r/'health').write_text(json.dumps({'ha':a,'100':b}))
 def run_cmd(self,arg='--once',ok=True):
  r=subprocess.run(['sh',str(SCRIPT),arg],env=self.env,capture_output=True,text=True,timeout=5)
  if ok:self.assertEqual(r.returncode,0,r.stdout+r.stderr)
  else:self.assertNotEqual(r.returncode,0,r.stdout+r.stderr)
  return r
 def target(self):return json.loads((self.r/'config').read_text())['firewall.@redirect[1].dest_ip']
 def test_hysteresis_and_no_steady_reload(self):
  self.run_cmd();self.run_cmd();self.assertEqual(self.target(),'10.77.0.11');self.run_cmd();self.assertEqual(self.target(),'10.77.0.12')
  count=(self.r/'calls').read_text().count('["fw4", "reload"]');self.run_cmd();self.assertEqual((self.r/'calls').read_text().count('["fw4", "reload"]'),count)
  self.health(False,True);self.run_cmd();self.assertEqual(self.target(),'10.77.0.12');self.run_cmd();self.assertEqual(self.target(),'10.77.0.11')
  self.assertEqual(json.loads((self.r/'config').read_text())['firewall.lan_other.dest_ip'],'10.77.0.40')
 def test_both_down_preserves_current(self):
  self.run_cmd('--force-ha');self.health(False,False)
  for _ in range(3):self.run_cmd()
  self.assertEqual(self.target(),'10.77.0.12')
 def test_foreign_staged_changes_preserved(self):
  (self.r/'pending').write_text(json.dumps({**self.original,'firewall.unrelated.note':'keep'}));before=(self.r/'pending').read_text();self.run_cmd('--force-ha',False)
  self.assertEqual((self.r/'pending').read_text(),before);self.assertEqual(self.target(),'10.77.0.11')
 def test_reload_failure_restores_owned_fields(self):
  (self.r/'fail-reload').touch();self.run_cmd('--force-ha',False);self.assertEqual(json.loads((self.r/'config').read_text()),self.original)
 def test_failed_forced_target_is_rejected(self):
  self.health(False,True);self.run_cmd('--force-ha',False);self.assertEqual(self.target(),'10.77.0.11')
 def test_overlay_idempotent_preserves_recovery(self):
  spec=importlib.util.spec_from_file_location('overlay',ROOT/'scripts/haos-primary-overlay.py');m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
  canonical=(ROOT/'deploy/haos/recovery-haproxy/haproxy.cfg').read_text()
  live='global\n    maxconn 2048\nfrontend recovery_https_tcp\n    bind :8443\n    use_backend be_runet_vpn if sni_runet_vpn\n    default_backend be_100_https\nbackend be_100_https\n    mode tcp\n    server old 10.77.0.11:443 check\nbackend keep_auth\n    server auth 127.0.0.1:18991 check\n'
  result=m.render(live,canonical);self.assertEqual(m.render(result,canonical),result);self.assertIn('backend keep_auth\n    server auth 127.0.0.1:18991 check',result);self.assertIn('10.77.0.12:23447',result);self.assertIn('10.77.0.11:14443 send-proxy-v2',result)
if __name__=='__main__':unittest.main()
