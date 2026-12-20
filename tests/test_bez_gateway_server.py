#!/usr/bin/env python3
"""Safe offline contract tests for headless Bez Gateway (no network or root)."""
import importlib.util
import json
import pathlib
import plistlib
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT=pathlib.Path(__file__).resolve().parent.parent
SPEC=importlib.util.spec_from_file_location("bez_gateway",ROOT/"scripts/bez-gateway-server.py")
mod=importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(mod)

def config():
    # Globally classified literals only for rendering; these tests never dial them.
    return {
      "log":{"loglevel":"warning"},
      "inbounds":[
        {"tag":"socks-in","port":10808,"listen":"127.0.0.1",
         "protocol":"socks","settings":{"auth":"noauth","udp":True}},
        {"tag":"http-in","port":10809,"listen":"127.0.0.1",
         "protocol":"http"}],
      "outbounds":[
        {"tag":"de-httpupgrade","protocol":"vless","settings":{"vnext":[{"address":"1.1.1.1","port":443}]}},
        {"tag":"us-reality","protocol":"vless","settings":{"vnext":[{"address":"8.8.8.8","port":443}]}},
        {"tag":"direct","protocol":"freedom"},
        {"tag":"block","protocol":"blackhole"}],
      "routing":{
        "rules":[
          {"type":"field","ip":["10.0.0.0/8","172.16.0.0/12","192.168.0.0/16"],"outboundTag":"direct"},
          {"type":"field","domain":["domain:z.ai"],"outboundTag":"direct"},
          {"type":"field","domain":["domain:t.me"],"balancerTag":"bez-us"},
          {"type":"field","domain":["domain:youtube.com"],"balancerTag":"bez-de"},
          {"type":"field","network":"tcp,udp","outboundTag":"direct"}],
        "balancers":[
          {"tag":"bez-de","selector":["de-httpupgrade"],"fallbackTag":"de-httpupgrade","strategy":{"type":"leastPing"}},
          {"tag":"bez-us","selector":["us-reality"],"fallbackTag":"us-reality","strategy":{"type":"leastPing"}}]},
      "observatory":{"subjectSelector":["de-","us-"],"probeInterval":"10s"}
    }

class GatewayTests(unittest.TestCase):
 def test_preserves_regional_policy_and_forces_encrypted_fallback(self):
    original=config()
    changed,port=mod.build_gateway_xray(original)
    self.assertEqual(port,10808)
    self.assertEqual(original["routing"]["rules"][-1]["outboundTag"],"direct")
    rules=changed["routing"]["rules"]
    self.assertTrue(any(r.get("balancerTag")=="bez-de" for r in rules))
    self.assertTrue(any(r.get("balancerTag")=="bez-us" for r in rules))
    self.assertEqual(rules[-1],{"type":"field","network":"tcp,udp","balancerTag":"bez-gateway-encrypted"})
    self.assertFalse(any("domain" in r and r.get("outboundTag")=="direct" for r in rules))
    self.assertTrue(any("ip" in r and r.get("outboundTag")=="direct" for r in rules))
    self.assertEqual(len(changed["routing"]["balancers"]),3)
 def test_tun_uses_same_xray_socks_and_pins_all_endpoints(self):
    changed,port=mod.build_gateway_xray(config())
    tun=mod.singbox_tun_config(port,changed)
    self.assertEqual(tun["outbounds"][0]["server"],"127.0.0.1")
    self.assertEqual(tun["outbounds"][0]["server_port"],10808)
    self.assertTrue(tun["inbounds"][0]["auto_route"])
    self.assertEqual(tun["route"]["rules"][1]["process_name"],["xray"])
    cidrs=tun["route"]["rules"][2]["ip_cidr"]
    self.assertIn("1.1.1.1/32",cidrs)
    self.assertIn("8.8.8.8/32",cidrs)
    self.assertEqual(tun["route"]["final"],"bez-xray")
 def test_public_direct_ip_rejected(self):
    bad=config()
    bad["routing"]["rules"][0]["ip"].append("8.8.8.8/32")
    with self.assertRaisesRegex(ValueError,"DIRECT_PUBLIC_IP_ROUTE"):
        mod.build_gateway_xray(bad)
 def test_rejects_balancer_selecting_unencrypted_outbound(self):
    bad=config()
    bad["routing"]["balancers"][0]["selector"]=["direct"]
    with self.assertRaisesRegex(ValueError,"UNSAFE_BALANCER"):
        mod.build_gateway_xray(bad)
 def test_rejects_unencrypted_balancer_fallback(self):
    bad=config()
    bad["routing"]["balancers"][0]["fallbackTag"]="direct"
    with self.assertRaisesRegex(ValueError,"UNSAFE_BALANCER"):
        mod.build_gateway_xray(bad)
 def test_private_geosite_is_expanded_to_local_ranges(self):
    fixture=config()
    fixture["routing"]["rules"][0]["ip"]=["geoip:private"]
    changed,_=mod.build_gateway_xray(fixture)
    direct=next(r for r in changed["routing"]["rules"] if r.get("outboundTag")=="direct")
    self.assertIn("192.168.0.0/16",direct["ip"])
    self.assertNotIn("geoip:private",direct["ip"])
 def test_reserved_public_fake_ip_is_not_direct(self):
    bad=config()
    bad["routing"]["rules"][0]["ip"].append("203.0.113.1/32")
    with self.assertRaisesRegex(ValueError,"DIRECT_PUBLIC_IP_ROUTE"):
        mod.build_gateway_xray(bad)
 def test_no_loopback_socks_rejected(self):
    bad=config()
    bad["inbounds"][0]["listen"]="0.0.0.0"
    with self.assertRaisesRegex(ValueError,"NO_SAFE_LOOPBACK_SOCKS"):
        mod.build_gateway_xray(bad)
 def test_no_encrypted_endpoints_rejected(self):
    bad=config()
    bad["outbounds"]=bad["outbounds"][2:]
    with self.assertRaisesRegex(ValueError,"NO_ENCRYPTED_ENDPOINT"):
        mod.build_gateway_xray(bad)
 def test_unknown_route_rejected(self):
    bad=config()
    bad["routing"]["rules"][2]={"type":"field","domain":["domain:t.me"],"outboundTag":"direct2"}
    with self.assertRaisesRegex(ValueError,"UNVERIFIED_ROUTING_RULE"):
        mod.build_gateway_xray(bad)
 def test_endpoint_addresses_must_be_pinned(self):
    bad=config()
    bad["outbounds"][0]["settings"]["vnext"][0]["address"]="vpn2.example.com"
    with self.assertRaisesRegex(ValueError,"ENDPOINT_IP_UNPINNED"):
        mod.endpoint_ipv4(bad)
 def test_system_services_are_independent_of_gui_domain(self):
    xray,port=mod.build_gateway_xray(config())
    launch=plistlib.loads(mod.plist_data(mod.LABEL_XRAY,"/usr/local/bin/xray",
                         ["run","-config","/tmp/bezcfg"],username="vpnuser"))
    self.assertEqual(launch["Label"],mod.LABEL_XRAY)
    self.assertTrue(launch["RunAtLoad"])
    self.assertTrue(launch["KeepAlive"])
    self.assertEqual(launch["UserName"],"vpnuser")
    self.assertFalse("gui/501" in str(launch))
    tun=plistlib.loads(mod.plist_data(mod.LABEL_TUN,"/usr/local/bin/sing-box",
                         ["run","-c","/tmp/tun"]))
    self.assertNotIn("UserName",tun)
 def test_token_file_must_be_private(self):
    with tempfile.TemporaryDirectory() as d:
        p=pathlib.Path(d)/"token"
        p.write_text("NOT_A_REAL_TOKEN")
        p.chmod(0o644)
        with self.assertRaisesRegex(PermissionError,"MODE_0600"):
            mod.fetch_config(p)
 def test_gateway_does_not_embed_client_credentials_in_tun(self):
    src=config()
    src["outbounds"][0]["settings"]["vnext"][0]["users"]=[{"id":"SECRET_TEST_SENTINEL"}]
    changed,port=mod.build_gateway_xray(src)
    self.assertIn("SECRET_TEST_SENTINEL",json.dumps(changed))
    self.assertNotIn("SECRET_TEST_SENTINEL",json.dumps(mod.singbox_tun_config(port,changed)))
 def test_no_unreviewed_service_activation(self):
    with (patch.object(mod,"source_identity",return_value=None),
          patch.object(mod.os,"geteuid",return_value=0),
          patch.object(mod,"PREFS",pathlib.Path("/this-does-not-exist"))):
        with self.assertRaisesRegex(RuntimeError,"GATEWAY_NOT_INSTALLED"):
            mod.start()
 def test_status_is_safe_without_services(self):
    from contextlib import redirect_stdout
    from io import StringIO
    with (patch.object(mod,"client_dir",return_value=pathlib.Path("/no/client")),
          patch.object(mod,"binaries",return_value=(pathlib.Path("/no/xray"),pathlib.Path("/no/tun"))),
          patch.object(mod.sys,"platform","linux")):
        output=StringIO()
        with redirect_stdout(output):
            mod.status()
        result=json.loads(output.getvalue())
        self.assertFalse(result["xray_binary"])
        self.assertFalse(result["singbox_binary"])
 def test_headless_autoheal_waits_three_failures(self):
    from types import SimpleNamespace
    with tempfile.TemporaryDirectory() as td:
        state=pathlib.Path(td)/"health.json"
        restarts=[]
        def fake_cmd(args,timeout=10,check=False):
            restarts.append(args)
            return SimpleNamespace(returncode=0)
        with (patch.object(mod,"HEALTH_STATE",state),
              patch.object(mod,"proxy_canary",side_effect=[False,False,False,True]),
              patch.object(mod,"loaded",return_value=True),
              patch.object(mod,"cmd",side_effect=fake_cmd),
              patch.object(mod.time,"time",return_value=2000000000)):
            self.assertFalse(mod.check_and_heal(10808))
            self.assertFalse(mod.check_and_heal(10808))
            self.assertTrue(mod.check_and_heal(10808))
        self.assertEqual(len(restarts),1)
        self.assertIn(mod.LABEL_XRAY,restarts[0][-1])
        self.assertEqual(json.loads(state.read_text())["failures"],0)
 def test_endpoint_rejects_non_global_literals(self):
    for address in ("192.0.2.15", "127.0.0.1", "10.0.0.1", "2606:4700:4700::1111"):
        with self.subTest(address=address):
            changed=config()
            changed["outbounds"][0]["settings"]["vnext"][0]["address"]=address
            with self.assertRaisesRegex(ValueError, "^ENDPOINT_IP_INVALID$"):
                mod.endpoint_ipv4(changed)

 def test_plan_handles_fixture_without_identity_or_token(self):
    c=config()
    with tempfile.TemporaryDirectory() as tmp:
        p=pathlib.Path(tmp)/"config.json"
        p.write_text(json.dumps(c))
        result=__import__("subprocess").run(
            ["/usr/bin/python3",str(ROOT/"scripts/bez-gateway-server.py"),"plan",
             "--config",str(p)],capture_output=True,text=True,timeout=10)
        self.assertEqual(result.returncode,0,result.stderr)
        data=json.loads(result.stdout)
        self.assertTrue(data["eligible"])
        self.assertEqual(data["socks"],10808)

 def test_existing_gateway_is_not_mutated_by_install(self):
    import hashlib
    (ROOT/".tmp").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT/".tmp") as tmp:
        td=pathlib.Path(tmp); prefs=td/"prefs"; prefs.mkdir()
        (prefs/(mod.LABEL_XRAY+".plist")).write_text("existing")
        binary=td/"sing-box"; binary.write_bytes(b"fixture")
        with (patch.object(mod,"PREFS",prefs), patch.object(mod,"BASE",td/"base"),
              patch.object(mod,"TRUSTED_TUN_BIN",td/"base"/"sing-box"),
              patch.object(mod,"TUN_SHA256",hashlib.sha256(b"fixture").hexdigest()),
              patch.object(mod,"source_identity"), patch.object(mod.os,"geteuid",return_value=0),
              patch.object(mod,"binaries",return_value=(binary,binary)), patch.object(mod,"check_bins"),
              patch.object(mod,"load_source_config",return_value={}),
              patch.object(mod,"build_gateway_xray",return_value=({},10808)),
              patch.object(mod,"singbox_tun_config",return_value={}),
              patch.object(mod.os,"chmod"), patch.object(mod.os,"chown"),
              patch.object(mod,"atomic") as atomic):
            with self.assertRaisesRegex(RuntimeError,"ALREADY_INSTALLED_USE_RECONCILE"):
                mod.install(None)
            atomic.assert_not_called()
            self.assertFalse((td/"base").exists())


if __name__=="__main__":
 unittest.main()
