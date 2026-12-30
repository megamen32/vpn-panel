import importlib.util
import json
from pathlib import Path
import sys
import subprocess
import tempfile
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parent.parent
sys.path.insert(0,str(ROOT/'scripts/portable-haos-intel'))
spec=importlib.util.spec_from_file_location('portable_policy_sync',ROOT/'scripts/portable-haos-intel/policy_sync.py')
mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)


def transport():
    leaves=[{'type':'vless','tag':n,'uuid':'fixture','tls':{'enabled':True}}
            for n in ('de-one','de-two','us-one','us-two','fi-one')]
    groups=[{'type':'urltest','tag':'de-regional','outbounds':['de-one','de-two']},
            {'type':'urltest','tag':'us-regional','outbounds':['us-one','us-two']},
            {'type':'urltest','tag':'fi-regional','outbounds':['fi-one']},
            {'type':'urltest','tag':'world-auto','outbounds':['de-one','us-one']},
            {'type':'urltest','tag':'telegram-auto','outbounds':['de-one','us-one']}]
    return {'outbounds':leaves+groups}

POLICY={'rules':[{'text':'openai.com','match':'suffix','conditions':['internalDns'],'through':['vusa']},
                 {'text':'claude.ai','match':'suffix','conditions':['internalDns'],'through':['vpn2']}]}

class SyncTests(unittest.TestCase):
    def test_a_slow_exit_is_left_and_a_working_one_is_kept(self):
        tiers=(('us','fi','de'),('relay',))
        # The first choice is the best one, not the first that answers.
        first=mod.choose(None,{'us':900,'fi':300,'de':390,'relay':100},tiers)
        self.assertEqual(first,{'name':'fi','worse':0})
        # A modest gain does not move it, a threefold one does in the second round.
        self.assertEqual(mod.choose(first,{'fi':600,'de':300},tiers),first)
        once=mod.choose(first,{'fi':1200,'de':300},tiers)
        self.assertEqual(once,{'name':'fi','worse':1})
        self.assertEqual(mod.choose(once,{'fi':300,'de':300},tiers),first)
        self.assertEqual(mod.choose(once,{'fi':1200,'de':300},tiers),{'name':'de','worse':0})
        # A dead exit is left at once; the reserve serves only until it is needed.
        self.assertEqual(mod.choose(first,{'fi':None,'de':300},tiers),{'name':'de','worse':0})
        reserve=mod.choose(first,{'relay':100},tiers)
        self.assertEqual(reserve,{'name':'relay','worse':0})
        self.assertEqual(mod.choose(reserve,{'relay':100,'us':900},tiers),{'name':'us','worse':0})
        self.assertIsNone(mod.choose(first,{},tiers))

    def test_sites_for_the_usa_leave_it_only_when_it_is_silent(self):
        delays={'us-regional':900,'fi-regional':100,'de-regional':100}
        usa=mod.SELECTORS['panel-vusa-priority']
        self.assertEqual(mod.choose(None,delays,usa)['name'],'us-regional')
        self.assertEqual(mod.choose(None,dict(delays,**{'us-regional':None}),usa)['name'],'fi-regional')

    def test_preserves_valid_native_selector_without_mutating_source(self):
        src=transport(); current={'outbounds':[{'type':'selector','tag':'ai-route',
                    'outbounds':['de-regional','us-regional'],'default':'de-regional'}]}
        out=mod.preserve_portable_groups(src,current)
        self.assertNotIn('ai-route',[x['tag'] for x in src['outbounds']])
        self.assertIn('ai-route',[x['tag'] for x in out['outbounds']])
        current['outbounds'][0]['outbounds']=['missing']
        with self.assertRaises(ValueError):mod.preserve_portable_groups(src,current)

    def test_old_haos_snapshot_preserves_provisioned_panel_transport(self):
        tag=mod.render_configs.PANEL_RELAY_TAG
        current={'outbounds':[{'type':'vless','tag':tag,'uuid':'fixture',
                    'tls':{'enabled':True,'server_name':mod.render_configs.PANEL_PUBLIC_SNI}},
                   {'type':'selector','tag':'ai-route','outbounds':[tag,'us-regional']}]}
        projected=mod.preserve_portable_groups(transport(),current)
        rendered=mod.render_configs.render_singbox(projected,POLICY)
        relay=next(x for x in rendered['outbounds'] if x['tag']==tag)
        self.assertEqual(relay['server'],mod.render_configs.PANEL_PUBLIC_HOST)
        self.assertNotIn('server',current['outbounds'][0])

    def test_unknown_restart_is_recorded_and_not_replayed(self):
        (ROOT/'.tmp').mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=ROOT/'.tmp') as td:
            root=Path(td);cfg=root/'singbox.json';dns=root/'dns.json';lock=root/'lock';pending=root/'pending.json'
            cfg.write_text(json.dumps(transport()));dns.write_text('{}')
            with (patch.object(mod,'CONFIG',cfg),patch.object(mod,'DNS_CONFIG',dns),
                  patch.object(mod,'CHOICE',root/'choice.json'),patch.object(mod,'SYNC_LOCK',lock),patch.object(mod,'PENDING',pending),
                  patch.object(mod,'fetch_policy',return_value=POLICY),
                  patch.object(mod,'fetch_haos_transport',return_value=transport()),
                  patch.object(mod,'proxy_delay',return_value=True),
                  patch.object(mod,'restart',side_effect=subprocess.TimeoutExpired('launchctl',15)) as restart,
                  patch.object(mod.subprocess,'run') as run):
                run.return_value.returncode=0
                with self.assertRaises(subprocess.TimeoutExpired):mod.sync_once()
                self.assertTrue(pending.exists());self.assertEqual(restart.call_count,1)
                with self.assertRaisesRegex(RuntimeError,'PENDING_RECONCILIATION'):mod.sync_once()
                self.assertEqual(restart.call_count,1)

    def test_new_panel_candidate_is_probed_after_restart(self):
        source=transport()
        tag=mod.render_configs.PANEL_RELAY_TAG
        source['outbounds'].append({'type':'vless','tag':tag,'server':'10.77.0.11',
            'server_port':23447,'uuid':'fixture','tls':{'enabled':True,
            'server_name':mod.render_configs.PANEL_PUBLIC_SNI}})
        (ROOT/'.tmp').mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=ROOT/'.tmp') as td:
            root=Path(td);cfg=root/'singbox.json';cfg.write_text(json.dumps(transport()))
            dns=root/'dns.json';dns.write_text('{}')
            with (patch.object(mod,'CONFIG',cfg),patch.object(mod,'DNS_CONFIG',dns),
                  patch.object(mod,'CHOICE',root/'choice.json'),patch.object(mod,'SYNC_LOCK',root/'lock'),patch.object(mod,'PENDING',root/'pending'),
                  patch.object(mod,'fetch_policy',return_value=POLICY),
                  patch.object(mod,'fetch_haos_transport',return_value=source),
                  patch.object(mod,'restart') as restart,patch.object(mod,'wait_selector_ready'),
                  patch.object(mod,'select_region') as select,patch.object(mod,'proxy_ready',return_value=True),
                  patch.object(mod.subprocess,'run') as run):
                run.return_value.returncode=0
                def probe(name):
                    self.assertEqual(restart.call_count,1)
                    return 5 if name==tag else None
                with patch.object(mod,'proxy_delay',side_effect=probe):
                    self.assertEqual(set(mod.sync_once()['selected'].values()),{tag})
                self.assertEqual({call.args for call in select.call_args_list},{(s,tag) for s in mod.SELECTORS})

    def test_applies_once_and_rolls_back_failed_canary(self):
        (ROOT/'.tmp').mkdir(exist_ok=True)
        for ready in (True,False):
            with tempfile.TemporaryDirectory(dir=ROOT/'.tmp') as td:
                root=Path(td);cfg=root/'singbox.json';dns=root/'dns.json';lock=root/'lock'
                original=json.dumps(transport()).encode();cfg.write_bytes(original);dns.write_text('{}')
                with (patch.object(mod,'CONFIG',cfg),patch.object(mod,'DNS_CONFIG',dns),
                      patch.object(mod,'CHOICE',root/'choice.json'),patch.object(mod,'SYNC_LOCK',lock),patch.object(mod,'PENDING',root/'pending.json'),
                      patch.object(mod,'fetch_policy',return_value=POLICY),
                      patch.object(mod,'fetch_haos_transport',return_value=transport()),
                      patch.object(mod,'proxy_delay',side_effect=lambda n:5 if n=='us-regional' else None),
                      patch.object(mod,'restart') as restart,patch.object(mod,'select_region') as select,
                      patch.object(mod,'wait_selector_ready'),
                      patch.object(mod,'proxy_ready',side_effect=([True] if ready else [False,True])),
                      patch.object(mod.subprocess,'run') as run):
                    run.return_value.returncode=0
                    if ready:
                        result=mod.sync_once();self.assertTrue(result['changed'])
                        self.assertEqual(set(result['selected'].values()),{'us-regional'});self.assertEqual(select.call_count,2)
                        self.assertFalse(mod.sync_once()['changed']);self.assertEqual(restart.call_count,1)
                    else:
                        with self.assertRaisesRegex(RuntimeError,'POST_RESTART_CANARY_FAILED'):mod.sync_once()
                        self.assertEqual(cfg.read_bytes(),original);self.assertEqual(restart.call_count,2)
                        self.assertFalse((root/'pending.json').exists())

if __name__=='__main__':unittest.main()
