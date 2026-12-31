import json,pathlib,subprocess,sys,tempfile,unittest,yaml
from test_relay import inventory,render
ROOT=pathlib.Path(__file__).resolve().parent
class Image(unittest.TestCase):
 def test_validated_inventory_generates_locked_down_container_files(self):
  from entrypoint import prepare
  s=inventory(); spec=render(s); self.assertEqual(spec.returncode,0,spec.stderr)
  cfg=next(d['data'] for d in yaml.safe_load_all(spec.stdout) if d['kind']=='ConfigMap')
  with tempfile.TemporaryDirectory() as td:
   root=pathlib.Path(td); src=root/'input';dst=root/'output';src.mkdir();dst.mkdir()
   for name,value in cfg.items():
    (src/name).write_text(value);(src/name).chmod(0o444)
   prepare(src,dst,74,74,expected_owner=None)
   self.assertEqual((dst/'relay'/'dev-a').read_text(),cfg['dev-a']); self.assertEqual((dst/'relay'/'dev-b').read_text(),cfg['dev-b'])
   self.assertEqual((dst/'relay'/'dev-a').stat().st_mode&0o777,0o644)
   passwd=(dst/'nss'/'passwd').read_text(); self.assertIn('dev-a:x:200:200:',passwd); self.assertIn('dev-b:x:201:201:',passwd); self.assertIn('relay-admin:x:264:264:',passwd); self.assertIn('/bin/false',passwd)
   self.assertNotIn('shellmcp',passwd); self.assertEqual((dst/'nss'/'shadow').stat().st_mode&0o777,0o600)
   with self.assertRaises((ValueError,OSError)): prepare(src,dst,74,74,expected_owner=None)
 def test_tampered_config_and_missing_inventory_refuse(self):
  from entrypoint import prepare
  s=inventory(); cfg=next(d['data'] for d in yaml.safe_load_all(render(s).stdout) if d['kind']=='ConfigMap')
  for mutation in ['device.conf','inventory.json','dev-a']:
   with tempfile.TemporaryDirectory() as td:
    root=pathlib.Path(td);src=root/'input';dst=root/'output';src.mkdir();dst.mkdir()
    for name,value in cfg.items():
     (src/name).write_text(value);(src/name).chmod(0o444)
    (src/mutation).chmod(0o644);(src/mutation).write_text('tamper');(src/mutation).chmod(0o444)
    with self.assertRaises((ValueError,OSError)): prepare(src,dst,74,74,expected_owner=None)
    self.assertFalse(any(dst.iterdir()))
 def test_manifest_has_prepare_init_readonly_identity_mounts_and_pinned_build(self):
  p=render(inventory());dep=next(d for d in yaml.safe_load_all(p.stdout) if d['kind']=='Deployment');pod=dep['spec']['template']['spec'];self.assertEqual(len(pod['initContainers']),1); self.assertEqual(pod['initContainers'][0]['args'],['prepare']);self.assertEqual(pod['initContainers'][0]['securityContext']['capabilities']['drop'],['ALL']);
  for c in pod['containers']:
   self.assertEqual(c['args'],[c['name']]);self.assertTrue(c['securityContext']['readOnlyRootFilesystem']);self.assertTrue(all(m['readOnly'] for m in c['volumeMounts'] if m['mountPath'] in ('/relay','/etc/passwd','/etc/group','/etc/shadow','/etc/nsswitch.conf','/hostkeys')))
   self.assertEqual({m['mountPath'] for m in c['volumeMounts'] if m.get('subPath','').startswith('nss/')},{'/etc/passwd','/etc/group','/etc/shadow','/etc/nsswitch.conf'})
  docker=(ROOT/'Dockerfile').read_text(); self.assertIn('debian:bookworm-slim@sha256:89752e4ca018819124905ecbc6990f385c0e2aab3b7cf7ccb104d7ad3fc5ab5b',docker);self.assertIn('20261230T000000Z',docker);self.assertIn('77737fa4b34f2693e982cc9ee35736816c35a7778fc2d326cc1bbf5b301fe1aa',docker);self.assertIn('c56602aad8083b9e39f59ca67a9dd6ca7cf11f06509a9526c35c3b3faeb30aa2',docker);self.assertIn('ENTRYPOINT',docker)
if __name__=='__main__':unittest.main()
