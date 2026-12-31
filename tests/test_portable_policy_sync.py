import importlib.util
import json
import os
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

GUARDED=mod.render_configs.GUARDED_SELECTOR
PLANNER=os.environ.get('BEZ_PLAN_BIN','')
RUN=subprocess.run
WAIT_EXITS=mod.wait_exits


def only_the_planner_runs(run):
    """Every program is a stand-in, except the real planner."""
    done=run.return_value
    done.returncode=0
    run.side_effect=lambda command,**kw:RUN(command,**kw) if command[0]==PLANNER else done


class SyncTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not os.access(PLANNER,os.X_OK):
            raise RuntimeError('BEZ_PLAN_BIN must identify the built real Rust bez-plan executable')

    def setUp(self):
        for name,value in (('PLANNER',PLANNER),('seen_exit',lambda name:(50,'FI')),
                           ('wait_exits',lambda names:None)):
            patcher=patch.object(mod,name,value);patcher.start();self.addCleanup(patcher.stop)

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

    def test_first_exits_leave_the_reserves_out(self):
        fast,us=mod.render_configs.FAST_SELECTOR,mod.render_configs.US_SELECTOR
        relay=mod.render_configs.PANEL_RELAY_TAG
        groups={fast:['fi-regional','de-regional',relay],us:['us-regional',relay,'fi-regional'],
                GUARDED:['claude-blocked','fi-regional']}
        self.assertEqual(mod.first_exits(groups),{'fi-regional','de-regional','us-regional'})
        self.assertEqual(mod.first_exits({us:[relay,'fi-regional']}),set())

    def test_exits_get_time_to_come_up_after_a_start(self):
        answers={'fi-regional':iter([None,None,40]),'de-regional':iter([None,50,50])}
        with patch.object(mod,'proxy_delay',side_effect=lambda name,limit:next(answers[name])) as probe:
            WAIT_EXITS(set(answers),pause=0)
        self.assertEqual(probe.call_count,6)
        with patch.object(mod,'proxy_delay',return_value=None) as probe:
            WAIT_EXITS({'fi-regional'},seconds=0,pause=0)
        self.assertEqual(probe.call_count,1)

    def test_waiting_for_exits_keeps_to_its_deadline(self):
        clock=[0.0]
        def silent(name,limit):
            clock[0]+=min(8,limit);return None
        def sleep(seconds):clock[0]+=seconds
        with patch.object(mod,'proxy_delay',side_effect=silent), \
             patch.object(mod.time,'monotonic',lambda:clock[0]), \
             patch.object(mod.time,'sleep',sleep):
            WAIT_EXITS({'fi-regional'},seconds=20,pause=2)
        self.assertEqual(clock[0],18)  # a third round would end at 28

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
                only_the_planner_runs(run)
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
                only_the_planner_runs(run)
                def probe(name):
                    self.assertEqual(restart.call_count,1)
                    return 5 if name==tag else None
                with patch.object(mod,'proxy_delay',side_effect=probe):
                    selected=mod.sync_once()['selected']
                self.assertEqual({selected[s] for s in mod.SELECTORS},{tag})
                self.assertEqual(selected[GUARDED],'de-regional')
                self.assertEqual({call.args for call in select.call_args_list},
                                 {(s,tag) for s in mod.SELECTORS}|{(GUARDED,'de-regional')})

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
                    only_the_planner_runs(run)
                    if ready:
                        result=mod.sync_once();self.assertTrue(result['changed'])
                        self.assertEqual({result['selected'][s] for s in mod.SELECTORS},{'us-regional'});self.assertEqual(select.call_count,3)
                        self.assertFalse(mod.sync_once()['changed']);self.assertEqual(restart.call_count,1)
                    else:
                        with self.assertRaisesRegex(RuntimeError,'POST_RESTART_CANARY_FAILED'):mod.sync_once()
                        self.assertEqual(cfg.read_bytes(),original);self.assertEqual(restart.call_count,2)
                        self.assertFalse((root/'pending.json').exists())

if __name__=='__main__':unittest.main()
