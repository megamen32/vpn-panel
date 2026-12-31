import os, pathlib, signal, subprocess, tempfile, time, unittest
ROOT=pathlib.Path(__file__).resolve().parent
LIB=ROOT/'supervisor.sh'
class Reference(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory(); self.dir=pathlib.Path(self.tmp.name)
  self.config=self.dir/'tunnel.conf'; self.config.write_text('SERVER_HOST=fixture.invalid\nSERVER_PORT=2222\nSERVER_USER=fixture-device\nREMOTE_PORT=22001\n')
  self.log=self.dir/'argv'; self.fake=self.dir/'fake-ssh'
  self.fake.write_text('#!/bin/sh\nprintf "%s\\n" "$@" >> "$FAKE_LOG"\nprintf "END\\n" >> "$FAKE_LOG"\nif [ -f "$FAKE_WAIT" ]; then trap \'echo TERM >> "$FAKE_LOG"; exit 0\' TERM; while :; do sleep 0.1; done; fi\nexit 1\n'); self.fake.chmod(0o700)
 def tearDown(self): self.tmp.cleanup()
 def env(self): return dict(os.environ,FAKE_LOG=str(self.log),FAKE_WAIT=str(self.dir/'wait'))
 def run_sh(self,script,*args): return subprocess.run(['sh','-c',script,'test',str(LIB),*map(str,args)],env=self.env(),capture_output=True,text=True,timeout=5)
 def test_valid_config_and_exact_ssh_arguments(self):
  p=self.run_sh('. "$1"; read_config "$2" || exit 1; run_ssh "$3" "$4"',self.config,self.fake,self.dir)
  self.assertEqual(p.returncode,1); argv=self.log.read_text().splitlines(); self.assertIn('-N',argv); self.assertIn('-T',argv); self.assertIn('127.0.0.1:22001:127.0.0.1:22',argv); self.assertIn('StrictHostKeyChecking=yes',argv); self.assertIn('ExitOnForwardFailure=yes',argv); self.assertIn('BatchMode=yes',argv); self.assertIn('ServerAliveInterval=20',argv); self.assertIn('ServerAliveCountMax=3',argv); self.assertEqual(argv[-3:],['--','fixture-device@fixture.invalid','END']); self.assertNotIn('0.0.0.0:22001:127.0.0.1:22',argv)
 def test_placeholders_injection_and_duplicates_refused(self):
  for extra in ['SERVER_HOST=CHANGE_ME','SERVER_HOST=-proxy','SERVER_PORT=0','REMOTE_PORT=22','SERVER_USER=x@bad','SERVER_HOST=fixture.invalid; touch nope','UNKNOWN=x']:
   key=extra.split('=',1)[0]; data='SERVER_HOST=fixture.invalid\nSERVER_PORT=2222\nSERVER_USER=fixture-device\nREMOTE_PORT=22001\n'; self.config.write_text('\n'.join(x for x in data.splitlines() if not x.startswith(key+'='))+'\n'+extra+'\n'); p=self.run_sh('. "$1"; read_config "$2"',self.config); self.assertNotEqual(p.returncode,0,extra)
  self.config.write_text(data+'REMOTE_PORT=22002\n'); self.assertNotEqual(self.run_sh('. "$1"; read_config "$2"',self.config).returncode,0)
  self.assertFalse(self.log.exists())
 def test_reconnect_backoff_and_term(self):
  proc=subprocess.Popen(['sh','-c','. "$1"; read_config "$2" || exit 1; supervise "$3" "$4"','test',str(LIB),str(self.config),str(self.fake),str(self.dir)],env=self.env(),stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
  try:
   deadline=time.monotonic()+7
   while time.monotonic()<deadline and (not self.log.exists() or self.log.read_text().count('END\n')<2): time.sleep(.05)
   self.assertEqual(self.log.read_text().count('END\n'),2)
   (self.dir/'wait').touch()
   deadline=time.monotonic()+8
   while time.monotonic()<deadline and self.log.read_text().count('END\n')<3: time.sleep(.05)
   self.assertEqual(self.log.read_text().count('END\n'),3)
   proc.send_signal(signal.SIGTERM); proc.wait(timeout=3)
   self.assertEqual(proc.returncode,0); self.assertIn('TERM\n',self.log.read_text()); self.assertEqual(self.log.read_text().count('END\n'),3)
  finally:
   if proc.poll() is None: proc.terminate(); proc.wait(timeout=3)
if __name__=='__main__': unittest.main()
