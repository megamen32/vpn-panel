import importlib.util
from pathlib import Path
import unittest

ROOT=Path(__file__).resolve().parent.parent
spec=importlib.util.spec_from_file_location('portable_haos_policy',ROOT/'scripts/portable-haos-intel/render_configs.py')
mod=importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

class PolicyRenderTests(unittest.TestCase):
    def source(self):
        leaves=[{'type':'vless','tag':n,'uuid':'fixture','tls':{'enabled':True}}
                for n in ('de-one','de-two','us-one','us-two','fi-one')]
        groups=[{'type':'urltest','tag':'de-regional','outbounds':['de-one','de-two']},
                {'type':'urltest','tag':'us-regional','outbounds':['us-one','us-two']},
                {'type':'urltest','tag':'fi-regional','outbounds':['fi-one']},
                {'type':'urltest','tag':'world-auto','outbounds':['de-one','us-one']},
                {'type':'urltest','tag':'telegram-auto','outbounds':['de-one','us-one']},
                {'type':'selector','tag':'ai-route','outbounds':['de-regional','us-regional']}]
        return {'outbounds':leaves+groups}

    def test_dns_uses_non_lan_fake_ip_only_for_staged_config(self):
        policy={'rules':[{'text':f'd{i}.example','match':'suffix',
                          'conditions':['internalDns'],'through':['vpn2']} for i in range(101)]}
        config=mod.render_dns({},policy)
        self.assertEqual(config['edgeProfiles']['local']['ipv4'],'203.0.113.7')
        self.assertEqual(config['udpListen']['host'],'10.77.1.44')

    def test_profile_can_be_used_on_another_private_lan(self):
        policy={'rules':[{'text':f'd{i}.example','match':'suffix',
                          'conditions':['internalDns'],'through':['vpn2']} for i in range(101)]}
        dns=mod.render_dns({},policy,'192.168.77.12','203.0.113.42',12053,24128)
        self.assertEqual(dns['udpListen'],{'host':'192.168.77.12','port':12053,'profile':'local'})
        self.assertEqual(dns['edgeProfiles']['local']['ipv4'],'203.0.113.42')
        self.assertEqual(dns['httpProxy']['port'],24128)
        policy['rules'].append({'text':'openai.com','match':'suffix','conditions':['internalDns'],'through':['vusa']})
        transport=mod.render_singbox(self.source(),policy,24128,19095)
        self.assertEqual(transport['inbounds'][0]['listen_port'],24128)
        self.assertEqual(transport['experimental']['clash_api']['external_controller'],'127.0.0.1:19095')
        for lan,fake in [('8.8.8.8','203.0.113.42'),('192.168.77.12','192.168.77.13')]:
            with self.assertRaises(ValueError):mod.render_dns({},policy,lan,fake,12053,24128)

    def test_panel_rules_control_regional_routes_in_order(self):
        policy={'rules':[
          {'id':'openai','text':'openai.com','match':'suffix','conditions':['internalDns'],'through':['vusa']},
          {'id':'exact','text':'special.openai.com','match':'exact','conditions':['internalDns'],'through':['vpn2']},
          {'id':'claude','text':'claude.ai','match':'suffix','conditions':['internalDns'],'through':['vpn2']},
          {'id':'external','text':'ignore.example','match':'exact','conditions':['externalDns'],'through':['vusa']},
        ]}
        out=mod.render_singbox(self.source(),policy)
        rules=out['route']['rules']
        self.assertEqual(rules[0]['domain'],['special.openai.com'])
        self.assertEqual(rules[0]['outbound'],'panel-vpn2-fast')
        self.assertEqual(rules[1]['domain_suffix'],['openai.com'])
        self.assertEqual(rules[1]['outbound'],'panel-vusa-priority')
        group=next(x for x in out['outbounds'] if x['tag']=='panel-vusa-priority')
        self.assertEqual(group['outbounds'],['us-regional','fi-regional','de-regional'])
        self.assertEqual(group['default'],'us-regional')
        self.assertEqual(rules[2]['domain_suffix'],['claude.ai'])
        self.assertEqual(rules[2]['outbound'],'panel-vpn2-fast')
        self.assertEqual(out['route']['final'],'panel-vpn2-fast')
        self.assertFalse(any('ignore.example' in str(r) for r in rules))

    def test_missing_generic_ai_selector_does_not_override_panel_rule(self):
        source=self.source()
        source['outbounds']=[x for x in source['outbounds'] if x['tag']!='ai-route']
        policy={'rules':[{'text':'openai.com','match':'suffix','conditions':['internalDns'],'through':['vusa']}]}
        out=mod.render_singbox(source,policy)
        rules=out['route']['rules']
        self.assertEqual(rules[0]['outbound'],'panel-vusa-priority')
        ai_rule=[r for r in rules if 'openai.com' in (r.get('domain_suffix') or [])][-1]
        self.assertEqual(ai_rule['outbound'],'world-auto')
        cidr=[r for r in rules if r.get('ip_cidr')]
        self.assertEqual(cidr[0]['outbound'],'panel-vusa-priority')
        lan={i['tag']:i for i in out['inbounds']}['lan-proxy']
        self.assertEqual(lan['type'],'mixed')
        self.assertEqual(lan['listen_port'],3128)
        tun={i['tag']:i for i in out['inbounds']}['tg-tun']
        self.assertEqual(tun['type'],'tun')
        self.assertNotIn('interface_name',tun, 'Darwin must allocate an available utunN')
        self.assertEqual(tun['route_address'],mod.TELEGRAM_DC_CIDRS)
        self.assertTrue(tun['auto_route'])

    def test_public_panel_auto_preserves_credentials_native_reserves_and_tun(self):
        source=self.source()
        relay={'type':'vless','tag':mod.PANEL_RELAY_TAG,'server':'10.77.0.11',
               'server_port':23447,'uuid':'fixture-panel',
               'tls':{'enabled':True,'server_name':mod.PANEL_PUBLIC_SNI,
                      'reality':{'enabled':True,'public_key':'fixture-key','short_id':'abcd'}}}
        source['outbounds'].append(relay)
        policy={'rules':[{'text':'openai.com','match':'suffix','conditions':['internalDns'],'through':['vusa']}]}
        out=mod.render_singbox(source,policy)
        by_tag={x['tag']:x for x in out['outbounds']}
        projected=by_tag[mod.PANEL_RELAY_TAG]
        self.assertEqual((projected['server'],projected['server_port']),(mod.PANEL_PUBLIC_HOST,443))
        self.assertEqual(projected['tls'],relay['tls'])
        self.assertEqual(projected['uuid'],relay['uuid'])
        self.assertEqual(relay['server'],'10.77.0.11')
        self.assertEqual(by_tag['panel-vusa-priority']['outbounds'],
                         ['us-regional',mod.PANEL_RELAY_TAG,'fi-regional','de-regional'])
        self.assertEqual(by_tag['ai-route']['default'],mod.PANEL_RELAY_TAG)
        self.assertTrue(next(x for x in out['inbounds'] if x['tag']=='tg-tun')['auto_route'])
        self.assertEqual(mod.render_singbox(out,policy),out)
        relay['tls']['server_name']='unexpected.example'
        with self.assertRaisesRegex(ValueError,'INVALID_PROVISIONED_PANEL_RELAY'):
            mod.render_singbox(source,policy)

    def test_unknown_or_multi_target_policy_is_not_silently_misrouted(self):
        for target in (['unknown'],['vpn2','vusa']):
            policy={'rules':[{'text':'example.org','match':'suffix','conditions':['internalDns'],'through':target}]}
            with self.assertRaises(ValueError):mod.render_singbox(self.source(),policy)

if __name__=='__main__':unittest.main()
