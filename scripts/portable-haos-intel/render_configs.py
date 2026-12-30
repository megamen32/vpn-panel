#!/usr/bin/env python3
"""Project the already-running HAOS SmartDNS and sing-box runtimes to Mac Intel.

No invented transports or credentials. Reads source snapshots; outputs separate
staged-only configs. Secrets stay in mode-0600 transport JSON, never stdout.
"""
import argparse
import copy
import ipaddress
import json
import os
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from operator_config import text as operator_text

LAN_IP = operator_text("portableHaosIntel.lanIp", "", env="BEZ_PORTABLE_LAN_IP")
# Requires UPVEL TCP/443 DNAT and hairpin SNAT before live activation.
FAKE_IP="203.0.113.7"
DNS_TEST_PORT=1053
SINGBOX_HTTP_PORT=23128
PANEL_RELAY_TAG="telegram-proxy5-panel"
# Two choices, because the rules ask for two things: "vusa" wants the USA and
# takes another country only as a reserve, "vpn2" wants the best of all. The
# panel relay adds one more hop: it answers about as soon as a direct exit but
# carries several times less, so it is a reserve, however fast it answers.
US_SELECTOR="panel-vusa-priority"
FAST_SELECTOR="panel-vpn2-fast"
SELECTORS={US_SELECTOR:(("us-regional",),(PANEL_RELAY_TAG,),("fi-regional","de-regional")),
           FAST_SELECTOR:(("fi-regional","de-regional","us-regional"),(PANEL_RELAY_TAG,))}
# Claude refuses some countries and may lock an account seen there, so its sites
# leave only through an exit whose country was seen and is admitted. The first
# member lets nothing out and is the default: the route opens after a check.
GUARDED_SITES=["anthropic.com","claude.ai","claude.com","claudeusercontent.com"]
GUARDED_SELECTOR="claude-guarded"
GUARDED_TIERS=(("fi-regional","de-regional","us-regional"),(PANEL_RELAY_TAG,))
BLOCKED="claude-blocked"
BLOCK_INBOUND="claude-block-in"
BLOCK_PORT=19179
PROBE_PREFIX="exit-probe-"
# A private listener per exit: the way to see the country behind that exit.
PROBE_PORTS={tag:BLOCK_PORT+1+index for index,tag in enumerate(tag for tier in GUARDED_TIERS for tag in tier)}
PANEL_PUBLIC_HOST = operator_text("portableHaosIntel.panelPublicHost", "", env="BEZ_PORTABLE_PANEL_PUBLIC_HOST")
PANEL_PUBLIC_PORT=443
PANEL_PUBLIC_SNI = operator_text("portableHaosIntel.panelPublicSni", "", env="BEZ_PORTABLE_PANEL_PUBLIC_SNI")

def validate_profile(lan_ip, fake_ip, dns_port, proxy_port):
    lan=ipaddress.IPv4Address(lan_ip)
    fake=ipaddress.IPv4Address(fake_ip)
    rfc1918=(ipaddress.IPv4Network("10.0.0.0/8"),ipaddress.IPv4Network("172.16.0.0/12"),ipaddress.IPv4Network("192.168.0.0/16"))
    if not any(lan in network for network in rfc1918):
        raise ValueError("LAN_IPV4_REQUIRED")
    if fake not in ipaddress.IPv4Network("203.0.113.0/24") or fake in (ipaddress.IPv4Address("203.0.113.0"),ipaddress.IPv4Address("203.0.113.255")):
        raise ValueError("TEST_NET_IPV4_REQUIRED")
    if any(type(port)!=int or not 1024<=port<=65535 for port in (dns_port,proxy_port)) or dns_port==proxy_port:
        raise ValueError("INVALID_PROFILE_PORT")


def render_dns(src, policy, lan_ip=LAN_IP, fake_ip=FAKE_IP,
               dns_port=DNS_TEST_PORT, proxy_port=SINGBOX_HTTP_PORT):
    validate_profile(lan_ip,fake_ip,dns_port,proxy_port)
    rows=policy.get("rules")
    if not isinstance(rows,list) or len(rows)<100:
        raise ValueError("INVALID_CANONICAL_PANEL_POLICY")
    protected=[r for r in rows if isinstance(r,dict) and "internalDns" in r.get("conditions",[])
               and r.get("match") in ("exact","suffix") and r.get("through",["direct"])[0]!="direct"]
    if len(protected)<80:
        raise ValueError("PROTECTED_RULES_MISSING")
    base={
        "defaultClientId":"home-intel",
        "baseDotName":src.get("baseDotName") or operator_text("portableHaosIntel.baseDotName", env="BEZ_PORTABLE_BASE_DOT_NAME", required=True),
        "dohListen":{"host":"127.0.0.1","port":18053,"profile":"local"},
        "dotListen":{"host":"127.0.0.1","port":18853,"profile":"local"},
        "udpListen":{"host":lan_ip,"port":dns_port,"profile":"local"},
        "defaultRoute":"direct","localDefaultRoute":"direct",
        "clients":{"home-intel":{"enabled":True,"mode":"local","defaultRoute":"direct"}},
        "rules":rows,
        "directDns":src.get("directDns",{"host":"9.9.9.9","port":53,"timeoutMs":3000}),
        "proxyDoh":src.get("proxyDoh",{"urlHost":"cloudflare-dns.com","port":443,"path":"/dns-query","timeoutMs":6000}),
        "httpProxy":{"host":"127.0.0.1","port":proxy_port,"timeoutMs":5000},
        "edgeProfiles":{"local":{"enabled":True,"ipv4":fake_ip,"ttl":60}},
        "staticA":{},"staticASuffix":{},"staticAExclude":[],
        "sync":{},"edgeAuth":{},"edgeUdp":{},
    }
    return base

LAN_PROXY_PORT = 3128
TELEGRAM_DC_CIDRS = [
    "149.154.160.0/20", "91.108.4.0/22", "91.108.8.0/22", "91.108.12.0/22",
    "91.108.16.0/22", "91.108.20.0/22", "91.108.56.0/22",
]


def country_guard(names):
    """The outbounds, inbounds and rules that guard Claude. Pure."""
    exits=[tag for tier in GUARDED_TIERS for tag in tier if tag in names]
    def listener(tag,port):
        return {"type":"http","tag":tag,"listen":"127.0.0.1","listen_port":port}
    return {
      "outbounds":[{"type":"http","tag":BLOCKED,"server":"127.0.0.1","server_port":BLOCK_PORT},
                   {"type":"selector","tag":GUARDED_SELECTOR,"outbounds":[BLOCKED]+exits,
                    "default":BLOCKED,"interrupt_exist_connections":False}],
      "inbounds":[listener(BLOCK_INBOUND,BLOCK_PORT)]+
                 [listener(PROBE_PREFIX+tag,PROBE_PORTS[tag]) for tag in exits],
      "rules":[{"inbound":[BLOCK_INBOUND],"action":"reject"}]+
              [{"inbound":[PROBE_PREFIX+tag],"outbound":tag} for tag in exits]+
              [{"domain_suffix":GUARDED_SITES,"outbound":GUARDED_SELECTOR}]}


def render_singbox(src, policy, proxy_port=SINGBOX_HTTP_PORT, clash_port=9095,
                   lan_ip=LAN_IP, lan_proxy_port=LAN_PROXY_PORT):
    if any(type(port)!=int or not 1024<=port<=65535 for port in (proxy_port,clash_port)) or proxy_port==clash_port:
        raise ValueError("INVALID_PROXY_PORT")
    if not isinstance(src,dict) or not isinstance(src.get("outbounds"),list):
        raise ValueError("HAOS_TRANSPORT_NOT_AVAILABLE")
    outbounds=copy.deepcopy([x for x in src["outbounds"] if x.get("tag") not in (*SELECTORS,GUARDED_SELECTOR,BLOCKED)])
    names=[x.get("tag") for x in outbounds]
    if len(set(names))!=len(names) or any(x not in names for x in ("world-auto","de-regional","us-regional","telegram-auto")):
        raise ValueError("HAOS_AUTO_GROUPS_INCOMPLETE")
    vless=[x for x in outbounds if x.get("type")=="vless" and x.get("uuid") and x.get("tls",{}).get("enabled")]
    if len(vless)<5:
        raise ValueError("HAOS_VLESS_LEAVES_INCOMPLETE")
    # HAOS reaches the relay over the office LAN. Intel is on another LAN:
    # retain the provisioned Reality credentials and use its public SNI ingress.
    panel=next((x for x in outbounds if x.get("tag")==PANEL_RELAY_TAG),None)
    if panel is not None:
        if not PANEL_PUBLIC_HOST or not PANEL_PUBLIC_SNI:
            raise ValueError("PANEL_RELAY_PUBLIC_CONFIG_REQUIRED")
        if (panel.get("type")!="vless" or not panel.get("uuid")
            or not panel.get("tls",{}).get("enabled")
            or panel["tls"].get("server_name")!=PANEL_PUBLIC_SNI):
            raise ValueError("INVALID_PROVISIONED_PANEL_RELAY")
        panel["server"]=PANEL_PUBLIC_HOST
        panel["server_port"]=PANEL_PUBLIC_PORT
        for group in outbounds:
            if group.get("type")=="selector" and group.get("tag") in ("ai-route","telegram-route"):
                group["outbounds"]=[PANEL_RELAY_TAG]+[x for x in group["outbounds"] if x!=PANEL_RELAY_TAG]
                group["default"]=PANEL_RELAY_TAG
    # Match the panel's bestMatchingRule: exact beats suffix, then the longest
    # name wins; Python's stable sort preserves panel order for equal scores.
    rows=policy.get("rules") if isinstance(policy,dict) else None
    if not isinstance(rows,list):
        raise ValueError("PANEL_RULES_MISSING")
    targets={"vpn2":FAST_SELECTOR,"vusa":US_SELECTOR,"direct":"direct"}
    vusa_required=any(isinstance(r,dict) and "internalDns" in r.get("conditions",[])
                      and ("vusa" in r.get("through",[]) or "vpn2" in r.get("through",[])) for r in rows)
    if vusa_required:
        for selector,tiers in SELECTORS.items():
            candidates=[tag for tier in tiers for tag in tier if tag in names]
            outbounds.append({"type":"selector","tag":selector,
                              "outbounds":candidates,"default":candidates[0],
                              "interrupt_exist_connections":False})
        names.extend(SELECTORS)
    guard=country_guard(names)
    outbounds.extend(guard["outbounds"])
    selected=[]
    for row in rows:
        if not isinstance(row,dict) or "internalDns" not in row.get("conditions",[]):
            continue
        kind=row.get("match")
        name=row.get("text")
        through=row.get("through")
        if kind not in ("exact","suffix") or not isinstance(name,str) or not name:
            raise ValueError("INVALID_INTERNAL_DNS_RULE")
        if not isinstance(through,list) or len(through)!=1 or through[0] not in targets:
            raise ValueError("UNSUPPORTED_INTERNAL_DNS_TARGET")
        outbound=targets[through[0]]
        if outbound not in names:
            raise ValueError("POLICY_OUTBOUND_MISSING:"+outbound)
        selected.append(((10000 if kind=="exact" else 0)+len(name),
                         {"inbound":["transparent-edge-http"],
                          "domain" if kind=="exact" else "domain_suffix":[name],
                          "outbound":outbound}))
    selected.sort(key=lambda item:item[0],reverse=True)
    include=[rule for _,rule in selected]+[
      {"inbound":["transparent-edge-http"],"domain_suffix":["telegram.org","telegram.me","t.me","tdesktop.com","telegra.ph"],"outbound":US_SELECTOR if US_SELECTOR in names else "telegram-auto"},
      {"inbound":["transparent-edge-http"],"domain_suffix":["openai.com","chatgpt.com","anthropic.com","claude.ai","claude.com","oaistatic.com","oaiusercontent.com"],"outbound":"ai-route"},
    ]
    if "ai-route" not in names:
        include[-1]["outbound"]="world-auto"
    base={
      "log":{"level":"warn","timestamp":True},
      "inbounds":[{"type":"http","tag":"transparent-edge-http",
                   "listen":"127.0.0.1","listen_port":proxy_port},
                  # mixed = HTTP+SOCKS; открыт только в домашнюю LAN (за NAT роутера).
                  {"type":"mixed","tag":"lan-proxy","listen":lan_ip,"listen_port":lan_proxy_port},
                  # TUN: прозрачно замаршрутизированный на Intel трафик (Telegram DC);
                  # роутер ведёт DC-диапазоны шлюзом 10.77.1.44, авто-маршруты
                  # ставит sing-box (auto_route + route_address), оригинальный адрес
                  # назначения сохраняется — эквивалент TPROXY-ланы московского HAOS.
                  {"type":"tun","tag":"tg-tun",
                   "address":["172.19.0.1/30"],"mtu":1500,"stack":"gvisor",
                   "auto_route":True,"route_address":TELEGRAM_DC_CIDRS}]+guard["inbounds"],
      "outbounds":outbounds,
      "route":{"rules":guard["rules"]+include+[{"ip_cidr":TELEGRAM_DC_CIDRS,
                                 "outbound":US_SELECTOR if US_SELECTOR in names else "world-auto"}],"final":FAST_SELECTOR if FAST_SELECTOR in names else "world-auto","auto_detect_interface":True},
    }
    base["experimental"]={"clash_api":{"external_controller":"127.0.0.1:"+str(clash_port)}}
    return base

def save(path,doc,permissions=0o600):
    path.parent.mkdir(parents=True,exist_ok=True)
    if path.exists():
        raise RuntimeError("REFUSE_OVERWRITE_STAGED_CONFIG")
    data=(json.dumps(doc,ensure_ascii=False,indent=2,sort_keys=True)+"\n").encode()
    if permissions & 0o077:
        raise ValueError("STAGED_CONFIG_MUST_BE_PRIVATE")
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,permissions)
    with os.fdopen(fd,"wb") as f:
        os.fchmod(f.fileno(),permissions)
        f.write(data)
        f.flush()
        os.fsync(f.fileno())

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--haos-dns",required=True)
    p.add_argument("--haos-singbox",required=True)
    p.add_argument("--panel-policy",required=True)
    p.add_argument("--output",required=True)
    p.add_argument("--lan-ip",default=LAN_IP)
    p.add_argument("--fake-ip",default=FAKE_IP)
    p.add_argument("--dns-port",type=int,default=DNS_TEST_PORT)
    p.add_argument("--proxy-port",type=int,default=SINGBOX_HTTP_PORT)
    p.add_argument("--clash-port",type=int,default=9095)
    a=p.parse_args()
    out=Path(a.output)
    if out.exists() and any(out.iterdir()):
        raise RuntimeError("STAGING_DIRECTORY_NOT_EMPTY")
    dns=render_dns(json.loads(Path(a.haos_dns).read_text()),json.loads(Path(a.panel_policy).read_text()),
                   a.lan_ip,a.fake_ip,a.dns_port,a.proxy_port)
    sing=render_singbox(json.loads(Path(a.haos_singbox).read_text()),
                        json.loads(Path(a.panel_policy).read_text()),a.proxy_port,a.clash_port,lan_ip=a.lan_ip)
    save(out/"smartdns.json",dns)
    save(out/"singbox.json",sing)
    print(json.dumps({"staged":True,"listener_dns":a.dns_port,
                      "proxy_port":a.proxy_port,
                      "panel_rules":len(dns["rules"]),
                      "transport_group_count":sum(x.get("type") in ("urltest","selector") for x in sing["outbounds"]),
                      "transport_leaves":sum(x.get("type")=="vless" for x in sing["outbounds"])}))
if __name__=="__main__":
    main()
