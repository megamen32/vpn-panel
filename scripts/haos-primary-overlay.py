#!/usr/bin/env python3
"""Apply only public-entry-owned blocks, preserving live HAOS recovery/auth routes."""
import argparse,re,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from haos_special_direct import render as direct_special_routes

def generated(text,name):
    pat=r"# BEGIN GENERATED: "+re.escape(name)+r"\n.*?# END GENERATED: "+re.escape(name)
    m=re.search(pat,text,re.S)
    if not m: raise ValueError("Missing canonical block: "+name)
    return m.group(0),pat

def render(live,canonical):
    for name in ("regional ACLs","regional selections","regional backends"):
        block,pat=generated(canonical,name)
        if re.search(pat,live,re.S): live=re.sub(pat,lambda m:block,live,flags=re.S)
        elif name=="regional backends":live+="\n"+block+"\n"
        else:
            anchor="    use_backend be_runet_vpn if sni_runet_vpn\n"
            if live.count(anchor)!=1:raise ValueError("Ambiguous regional insertion")
            live=live.replace(anchor,block+"\n"+anchor)
    rule="    use_backend be_100_https if { nbsrv(be_100_https) gt 0 }\n"
    if rule not in live:
        anchor="    use_backend be_runet_vpn if sni_runet_vpn\n"
        live=live.replace(anchor,anchor+rule)
    pat=r"(?m)^backend be_100_https\n.*?(?=^(?:backend|frontend|listen) |\Z)"
    replacement="backend be_100_https\n    mode tcp\n    timeout server 660s\n    server vpnuser100_tls 10.77.0.11:14443 send-proxy-v2 check inter 2s fall 2 rise 2\n\n"
    live,count=re.subn(pat,lambda m:replacement,live,flags=re.S)
    if count!=1:raise ValueError("Missing/duplicate website backend")
    if "frontend recovery_https_tcp\n    timeout client 660s" not in live:
        live=live.replace("frontend recovery_https_tcp\n","frontend recovery_https_tcp\n    timeout client 660s\n",1)
    if "stats socket /tmp/public-entry.sock" not in live:
        live=live.replace("global\n","global\n    stats socket /tmp/public-entry.sock mode 600 level admin expose-fd listeners\n",1)
    # HAOS primary overlay also preserves the canonical direct special SNI.
    # Never reinsert the legacy HAProxy100 compatibility hop.
    live=direct_special_routes(live,allow_missing=True)
    return live

if __name__=="__main__":
    a=argparse.ArgumentParser();a.add_argument("live");a.add_argument("canonical");a.add_argument("output");o=a.parse_args()
    Path(o.output).write_text(render(Path(o.live).read_text(),Path(o.canonical).read_text()))
