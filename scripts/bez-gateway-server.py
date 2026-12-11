#!/usr/bin/env python3
"""Bez Gateway: opt-in headless Intel LAN gateway using the existing Bez client.

No new credentials: a personal VPN Panel token is provisioned by the operator
to a root-only file. Only Xray and sing-box own VPN transport. Never enable
home router DNS or forwarding from this script.
"""
from __future__ import annotations
import argparse
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import plistlib
import pwd
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

sys.path.insert(0, str(Path(__file__).resolve().parent))
from operator_config import text as operator_text, configuration_path

LABEL_XRAY = "com.bezrabotnyi.bez-gateway-xray"
LABEL_TUN = "com.bezrabotnyi.bez-gateway-tun"
LABEL_SYNC = "com.bezrabotnyi.bez-gateway-sync"
BASE = Path("/Library/Application Support/BezVPNGateway")
PREFS = Path("/Library/LaunchDaemons")
TOKEN = BASE / "panel-token"
XRAY_CONFIG = BASE / "xray-gateway.json"
TUN_CONFIG = BASE / "singbox-gateway.json"
STATUS = BASE / "status.json"
HEALTH_STATE = BASE / "health-state.json"
SOCKS_PORT_FILE = BASE / "socks-port"
TRUSTED_TUN_BIN = BASE / "sing-box"
# Exact binary from sing-box 1.13.14 darwin/amd64, obtained from the
# archive with pinned official digest in the existing Bez macOS installer.
TUN_SHA256 = "9e550c4cc3bdb8a6f3525bbaaf97624f517d1e37e0d5c76a439988483a5b27a6"
PUBLIC_URL = operator_text("bezGateway.publicUrl", "", env="BEZ_GATEWAY_PUBLIC_URL")
LAN = operator_text("bezGateway.lanIp", "", env="BEZ_GATEWAY_LAN_IP")
ROUTER = operator_text("bezGateway.routerIp", "", env="BEZ_GATEWAY_ROUTER_IP")
MAX_BYTES = 800000
USERNAME = operator_text("bezGateway.username", "", env="BEZ_GATEWAY_USERNAME")

def user_home(username=USERNAME):
    if not username:
        raise ValueError("BEZ_GATEWAY_USERNAME_REQUIRED")
    return Path(pwd.getpwnam(username).pw_dir)

def client_dir(username=USERNAME):
    return user_home(username) / "Library/Application Support/BezVPN"

def binaries(username=USERNAME):
    return client_dir(username) / "bin/xray", client_dir(username) / "bin/sing-box"

def cmd(args, timeout=12, check=False):
    cp = subprocess.run([str(a) for a in args], text=True,
                        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                        timeout=timeout)
    if check and cp.returncode:
        raise RuntimeError("command failed: " + str(args[0]) +
                           " exit " + str(cp.returncode))
    return cp

def atomic(path, content, mode=0o600):
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=str(path.parent), prefix="."+path.name+".",
                                     delete=False) as temp:
        temp.write(content)
        temp.flush()
        os.fsync(temp.fileno())
        tmp=Path(temp.name)
    os.chmod(tmp,mode)
    os.replace(tmp,path)

def safejson(obj):
    return (json.dumps(obj,ensure_ascii=False,indent=2,sort_keys=True)+"\n").encode()

def validate_panel_config(config):
    if not isinstance(config,dict):
        raise ValueError("BAD_BEZ_CONFIG")
    ins=config.get("inbounds")
    outs=config.get("outbounds")
    route=config.get("routing")
    if not isinstance(ins,list) or not isinstance(outs,list) or not isinstance(route,dict):
        raise ValueError("MISSING_XRAY_SECTIONS")
    socks=[i for i in ins if isinstance(i,dict) and i.get("protocol")=="socks"]
    if len(socks)!=1 or socks[0].get("listen")!="127.0.0.1":
        raise ValueError("NO_SAFE_LOOPBACK_SOCKS")
    port=socks[0].get("port")
    if type(port) is not int or not 1024<=port<=65535:
        raise ValueError("INVALID_SOCKS_PORT")
    for i in ins:
        if not isinstance(i,dict) or i.get("listen") not in ("127.0.0.1","::1"):
            raise ValueError("NON_LOOPBACK_INBOUND_DENIED")
    proxies=[o for o in outs if isinstance(o,dict) and
             o.get("protocol") in ("vless","vmess","trojan") and
             isinstance(o.get("tag"),str)]
    if not proxies:
        raise ValueError("NO_ENCRYPTED_ENDPOINT")
    ids={o["tag"] for o in outs if isinstance(o,dict) and isinstance(o.get("tag"),str)}
    if len(ids)!=len(outs):
        raise ValueError("DUPLICATE_OR_INVALID_OUTBOUND")
    return port, [o["tag"] for o in proxies]

def build_gateway_xray(config):
    """Use Bez Smart DNS region rules, but NEVER send external LAN traffic direct.

    Intel's upstream DNS controller already selects protected names. TLS SNI can
    still steer to DE vs US if visible, and unknown/ECH/IP destinations use
    encrypted leastPing fallback, not freedom.
    """
    config=json.loads(json.dumps(config))
    port,proxy_tags=validate_panel_config(config)
    route=config["routing"]
    rules=route.get("rules")
    if not isinstance(rules,list):
        raise ValueError("MISSING_ROUTING_RULES")
    # Xray balancer selectors match outbound tag prefixes. A valid balancer
    # name alone does not prevent selecting a direct (unencrypted) outbound.
    balancers=route.get("balancers",[])
    if not isinstance(balancers,list):
        raise ValueError("INVALID_BALANCERS")
    all_tags=[o["tag"] for o in config["outbounds"]]
    encrypted=set(proxy_tags)
    for balancer in balancers:
        if not isinstance(balancer,dict):
            raise ValueError("UNSAFE_BALANCER")
        selectors=balancer.get("selector")
        if not isinstance(selectors,list) or not selectors:
            raise ValueError("UNSAFE_BALANCER")
        for prefix in selectors:
            if not isinstance(prefix,str) or not prefix:
                raise ValueError("UNSAFE_BALANCER")
            matching=[tag for tag in all_tags if tag.startswith(prefix)]
            if not matching or any(tag not in encrypted for tag in matching):
                raise ValueError("UNSAFE_BALANCER")
        fallback=balancer.get("fallbackTag")
        if fallback is not None and fallback not in encrypted:
            raise ValueError("UNSAFE_BALANCER")
    safe=[]
    saw_private=False
    for rule in rules:
        if not isinstance(rule,dict) or rule.get("type")!="field":
            raise ValueError("UNKNOWN_ROUTING_RULE")
        if rule.get("outboundTag")=="direct":
            ips=rule.get("ip")
            if not isinstance(ips,list):
                # Local domain exceptions belong to router DNS, not Xray.
                continue
            local_ranges=["127.0.0.0/8","10.0.0.0/8","172.16.0.0/12",
                          "192.168.0.0/16","169.254.0.0/16",
                          "::1/128","fc00::/7","fe80::/10"]
            permitted=[ipaddress.ip_network(cidr) for cidr in local_ranges]
            parsed=[]
            for cidr in ips:
                if cidr=="geoip:private":
                    parsed.extend(local_ranges)
                    continue
                network=ipaddress.ip_network(cidr,strict=False)
                if not any(network.version==allowed.version and network.subnet_of(allowed)
                           for allowed in permitted):
                    raise ValueError("DIRECT_PUBLIC_IP_ROUTE")
                parsed.append(cidr)
            if not parsed:
                continue
            rule["ip"]=list(dict.fromkeys(parsed))
            if rule.get("domain"):
                raise ValueError("DIRECT_DOMAIN_MIXED_WITH_PRIVATE_IPS")
            saw_private=True
            safe.append(rule)
            continue
        if rule.get("outboundTag")=="block":
            safe.append(rule)
            continue
        tag=rule.get("balancerTag")
        if tag:
            allowed={b.get("tag") for b in route.get("balancers",[])
                     if isinstance(b,dict)}
            if tag not in allowed:
                raise ValueError("UNKNOWN_BALANCER")
            safe.append(rule)
            continue
        raise ValueError("UNVERIFIED_ROUTING_RULE")
    if not saw_private:
        raise ValueError("PRIVATE_DIRECT_ROUTE_MISSING")
    fallback="bez-gateway-encrypted"
    balancers=route.get("balancers",[])
    if not isinstance(balancers,list):
        raise ValueError("INVALID_BALANCERS")
    if any(b.get("tag")==fallback for b in balancers if isinstance(b,dict)):
        raise ValueError("BALANCER_NAME_COLLISION")
    balancers.append({"tag":fallback,"selector":proxy_tags,
                      "fallbackTag":proxy_tags[0],
                      "strategy":{"type":"leastPing"}})
    safe.append({"type":"field","network":"tcp,udp","balancerTag":fallback})
    route["rules"]=safe
    route["balancers"]=balancers
    validate_panel_config(config)
    return config,port

def endpoint_ipv4(config):
    addresses=[]
    for outbound in config.get("outbounds",[]):
        if not isinstance(outbound,dict) or outbound.get("protocol") not in ("vless","vmess","trojan"):
            continue
        for server in outbound.get("settings",{}).get("vnext",[]):
            if not isinstance(server,dict):continue
            addr=server.get("address","")
            try:
                ip=ipaddress.ip_address(addr)
            except ValueError:
                raise ValueError("ENDPOINT_IP_UNPINNED")
            if ip.version!=4 or not ip.is_global:
                raise ValueError("ENDPOINT_IP_INVALID")
            addresses.append(str(ip)+"/32")
    if not addresses:raise ValueError("NO_PINNED_EGRESS_IPS")
    return sorted(set(addresses))

def singbox_tun_config(port,config):
    endpoint_cidrs=endpoint_ipv4(config)
    cidrs=[
        "127.0.0.0/8","10.0.0.0/8","172.16.0.0/12",
        "192.168.0.0/16","169.254.0.0/16",
        "224.0.0.0/4","255.255.255.255/32",
        "::1/128","fe80::/10",
    ]+endpoint_cidrs
    return {
      "log":{"level":"warn","timestamp":True},
      "inbounds":[{"type":"tun","tag":"bez-gateway-tun",
                   "mtu":1400,"address":["172.19.0.1/30"],
                   "auto_route":True,"strict_route":False,"stack":"system"}],
      "outbounds":[{"type":"socks","tag":"bez-xray","server":"127.0.0.1",
                    "server_port":port}, {"type":"direct","tag":"direct"}],
      "route":{"rules":[
         {"inbound":["bez-gateway-tun"],"action":"sniff"},
         {"process_name":["xray"],"outbound":"direct"},
         {"ip_cidr":cidrs,"outbound":"direct"},
      ],"final":"bez-xray","auto_detect_interface":True}
    }

def plist_data(label,bin,args,username=None,interval=None):
    data={"Label":label,"ProgramArguments":[str(bin)]+list(args),
          "RunAtLoad":True,
          "StandardOutPath":"/var/log/"+label+".log",
          "StandardErrorPath":"/var/log/"+label+".err"}
    if interval is None:
        data["KeepAlive"]=True
        data["ThrottleInterval"]=15
    else:
        data["StartInterval"]=interval
    if username:
        data["UserName"]=username
    selected = configuration_path()
    environment = {key: os.environ[key] for key in
                   ("BEZ_GATEWAY_PUBLIC_URL", "BEZ_GATEWAY_LAN_IP",
                    "BEZ_GATEWAY_ROUTER_IP", "BEZ_GATEWAY_USERNAME") if key in os.environ}
    if selected is not None:
        environment["VPN_PANEL_INFRA_CONFIG"] = str(selected)
    if environment:
        data["EnvironmentVariables"] = environment
    return plistlib.dumps(data,fmt=plistlib.FMT_XML)

def source_identity():
    if sys.platform!="darwin":
        raise RuntimeError("MAC_ONLY")
    addr=cmd(["/usr/sbin/ipconfig","getifaddr","en0"],4)
    if addr.returncode or addr.stdout.strip()!=LAN:
        raise RuntimeError("UNEXPECTED_GATEWAY_HOST")
    router=cmd(["/sbin/route","-n","get",ROUTER],5)
    if router.returncode or "interface: en0" not in router.stdout:
        raise RuntimeError("NOT_ON_HOME_LAN")

def check_bins(xray,singbox):
    for path in (xray,singbox):
        if not path.is_file() or not os.access(path,os.X_OK):
            raise RuntimeError("BIN_MISSING:"+path.name)

def fetch_config(path=TOKEN):
    if path.stat().st_mode & 0o077:
        raise PermissionError("PANEL_TOKEN_FILE_MUST_BE_MODE_0600")
    token=path.read_text().strip()
    if not token or len(token)>1024 or any(ord(c)<33 for c in token):
        raise ValueError("BAD_TOKEN_FILE")
    if not PUBLIC_URL:
        raise ValueError("BEZ_GATEWAY_PUBLIC_URL_REQUIRED")
    req=urllib.request.Request(PUBLIC_URL,
         headers={"Authorization":"Bearer "+token,
                  "Accept":"application/json",
                  "User-Agent":"BezGateway/0.1"})
    with urllib.request.urlopen(req,timeout=16) as response:
        if response.status!=200:raise RuntimeError("PANEL_HTTP_NOT_OK")
        body=response.read(MAX_BYTES+1)
        if len(body)>MAX_BYTES:raise ValueError("CONFIG_TOO_LARGE")
    return json.loads(body)

def load_source_config():
    # For initial installation use a user-installed Bez from their account,
    # never extract credentials out of their CLI or ask for them in chat.
    source=client_dir()/"config-smart.json"
    if not source.is_file():
        raise RuntimeError("BEZ_USER_PROFILE_NOT_INSTALLED")
    return json.loads(source.read_text())

def run_tests(xray,singbox,xray_config,tun_config):
    # Never print command stderr: it may contain endpoint names or credentials.
    if cmd([xray,"run","-test","-config",xray_config],16).returncode!=0:
        raise RuntimeError("XRAY_CONFIG_VALIDATION_FAILED")
    if cmd([singbox,"check","-c",tun_config],16).returncode!=0:
        raise RuntimeError("TUN_CONFIG_VALIDATION_FAILED")

def install(source):
    source_identity()
    if os.geteuid()!=0:raise PermissionError("REQUIRE_ROOT")
    for label in (LABEL_XRAY,LABEL_TUN,LABEL_SYNC):
        if (PREFS/(label+".plist")).exists():
            raise RuntimeError("ALREADY_INSTALLED_USE_RECONCILE")
    xray,singbox=binaries()
    check_bins(xray,singbox)
    original=load_source_config() if source is None else json.loads(Path(source).read_text())
    out,port=build_gateway_xray(original)
    tun=singbox_tun_config(port,out)
    BASE.mkdir(parents=True,exist_ok=True)
    # The Xray system daemon drops to the Bez account. Its config remains
    # user-owned 0600, while root-owned token/tun stay 0600. Allow traversal
    # of the directory, never listing or reading arbitrary files.
    os.chmod(BASE,0o711)
    # Root's LaunchDaemon may NEVER execute a user-writable binary.
    # Verify exactly the pinned official build before publishing its bytes.
    data=singbox.read_bytes()
    if hashlib.sha256(data).hexdigest()!=TUN_SHA256:
        raise RuntimeError("UNTRUSTED_SINGBOX_BINARY")
    atomic(TRUSTED_TUN_BIN,data,0o755)
    os.chown(TRUSTED_TUN_BIN,0,0)
    staged=BASE/"xray-gateway.candidate.json"
    staged_tun=BASE/"singbox-gateway.candidate.json"
    atomic(staged,safejson(out))
    atomic(staged_tun,safejson(tun))
    try:
        run_tests(xray,TRUSTED_TUN_BIN,str(staged),str(staged_tun))
    except Exception:
        staged.unlink(missing_ok=True);staged_tun.unlink(missing_ok=True)
        raise
    os.replace(staged,XRAY_CONFIG)
    os.replace(staged_tun,TUN_CONFIG)
    atomic(SOCKS_PORT_FILE,(str(port)+"\n").encode())
    # Xray needs no elevated capabilities; system daemon will run as account.
    u=pwd.getpwnam(USERNAME)
    os.chown(XRAY_CONFIG,u.pw_uid,u.pw_gid)
    os.chmod(XRAY_CONFIG,0o600)
    atomic(PREFS/(LABEL_XRAY+".plist"),
           plist_data(LABEL_XRAY,xray,["run","-config",str(XRAY_CONFIG)],
                      username=USERNAME),0o644)
    atomic(PREFS/(LABEL_TUN+".plist"),
           plist_data(LABEL_TUN,TRUSTED_TUN_BIN,["run","-c",str(TUN_CONFIG)]),0o644)
    atomic(PREFS/(LABEL_SYNC+".plist"),
           plist_data(LABEL_SYNC,"/usr/bin/python3",
                      [str(Path(__file__).resolve()),"sync"],
                      interval=120),0o644)
    print(json.dumps({"prepared":True,"activated":False,
                      "xray_user":USERNAME,"socks_port":port,
                      "endpoint_count":len(endpoint_ipv4(out)),
                      "source":"Bez VPN Panel Smart policy; local user app",
                      "next_action":"start only after reviewed PF kill switch"}))

def loaded(label):
    state=cmd(["/bin/launchctl","print","system/"+label],5)
    return state.returncode==0 and "state = running" in state.stdout

def proxy_canary(port):
    result=cmd(["/usr/bin/curl","-4","-sS","--noproxy","",
                "--socks5-hostname","127.0.0.1:"+str(port),
                "--connect-timeout","5","--max-time","13",
                "-o","/dev/null","-w","%{http_code}",
                "https://www.gstatic.com/generate_204"],16)
    return result.returncode==0 and result.stdout.strip() in ("204","200")

def start():
    source_identity()
    if os.geteuid()!=0:raise PermissionError("REQUIRE_ROOT")
    for label in (LABEL_XRAY,LABEL_TUN):
        if not (PREFS/(label+".plist")).exists():
            raise RuntimeError("GATEWAY_NOT_INSTALLED:"+label)
    guard=Path("/usr/local/libexec/gptadmin-vpngw.sh")
    if not guard.is_file() or "BEZ_GATEWAY_TUN_READY" not in guard.read_text():
        raise RuntimeError("LAN_KILLSWITCH_NOT_BEZ_AWARE")
    v2box=cmd(["/usr/sbin/scutil","--nc","status","V2BOX"],5)
    if v2box.stdout.startswith("Connected"):
        raise RuntimeError("V2BOX_ACTIVE_REFUSE_DUAL_TUN")
    if not TOKEN.exists():
        raise RuntimeError("PANEL_TOKEN_NOT_PROVISIONED_REFUSE_START")
    for label in (LABEL_XRAY,LABEL_TUN):
        if cmd(["/bin/launchctl","print","system/"+label],4).returncode==0:
            raise RuntimeError("SERVICE_ALREADY_REGISTERED:"+label)
    xray_config=json.loads(XRAY_CONFIG.read_text())
    port,_=validate_panel_config(xray_config)
    started=[]
    try:
        for label in (LABEL_XRAY,LABEL_TUN):
            cp=cmd(["/bin/launchctl","bootstrap","system",
                    str(PREFS/(label+".plist"))],9)
            if cp.returncode:
                raise RuntimeError("SERVICE_BOOTSTRAP_FAILED:"+label)
            started.append(label)
            time.sleep(2)
        deadline=time.monotonic()+20
        while time.monotonic()<deadline:
            route=cmd(["/sbin/route","-n","get","9.9.9.9"],4)
            if all(loaded(label) for label in started) and (
               re.search(r"interface:\s+utun[0-9]+",route.stdout)) and proxy_canary(port):
                syncservice=cmd(["/bin/launchctl","bootstrap","system",
                                str(PREFS/(LABEL_SYNC+".plist"))],9)
                if syncservice.returncode:
                    raise RuntimeError("POLICY_SYNC_SUPERVISOR_START_FAILED")
                started.append(LABEL_SYNC)
                print(json.dumps({"started":True,"encrypted_proxy_canary":True,
                                  "utun_ready":True,"policy_sync":True,
                                  "login_gui_required":False}))
                return
            time.sleep(2)
        raise RuntimeError("BEZ_GATEWAY_LIVE_CANARY_FAILED")
    except BaseException:
        cmd(["/usr/sbin/sysctl","-w","net.inet.ip.forwarding=0"],4)
        for label in reversed(started):
            cmd(["/bin/launchctl","bootout","system/"+label],9)
        raise

def stop():
    source_identity()
    if os.geteuid()!=0:raise PermissionError("REQUIRE_ROOT")
    # Disable forwarding BEFORE taking down the encrypted tunnel.
    cmd(["/usr/sbin/sysctl","-w","net.inet.ip.forwarding=0"],4)
    for label in (LABEL_SYNC,LABEL_TUN,LABEL_XRAY):
        if cmd(["/bin/launchctl","print","system/"+label],4).returncode==0:
            cmd(["/bin/launchctl","bootout","system/"+label],9)
    print(json.dumps({"stopped":True,"forwarding_disabled":True}))

def check_and_heal(port):
    """Same conservative cadence as Bez: three failures, bounded cooldown.

    The Xray config retains the shared leastPing observatory and all regional
    endpoints. Only Xray is restarted, never the whole Mac or the router.
    """
    prior={"failures":0,"last_restart":0}
    try:
        prior.update(json.loads(HEALTH_STATE.read_text()))
    except (OSError,ValueError):
        pass
    if proxy_canary(port):
        atomic(HEALTH_STATE,safejson({"failures":0,
                                     "last_restart":prior.get("last_restart",0),
                                     "healthy_at":int(time.time())}))
        return True
    failures=min(100,int(prior.get("failures",0))+1)
    last=int(prior.get("last_restart",0))
    now=int(time.time())
    if failures>=3 and now-last>=300 and loaded(LABEL_XRAY):
        result=cmd(["/bin/launchctl","kickstart","-k","system/"+LABEL_XRAY],10)
        last=now
        if result.returncode==0 and proxy_canary(port):
            atomic(HEALTH_STATE,safejson({"failures":0,"last_restart":last,
                                         "healthy_at":int(time.time())}))
            return True
    atomic(HEALTH_STATE,safejson({"failures":failures,
                                 "last_restart":last,"healthy":False}))
    # Do not claim success, and do not alter UPVEL here. The PF guard checks
    # the actual HTTPS path before permitting LAN forwarding.
    return False

def sync():
    source_identity()
    if os.geteuid()!=0:raise PermissionError("REQUIRE_ROOT")
    if not TOKEN.exists():
        raise RuntimeError("PANEL_TOKEN_NOT_PROVISIONED_KEEP_LAST_GOOD")
    current=json.loads(XRAY_CONFIG.read_text())
    remote=fetch_config()
    candidate,port=build_gateway_xray(remote)
    next_tun=singbox_tun_config(port,candidate)
    xray,_=binaries()
    check_bins(xray,TRUSTED_TUN_BIN)
    staged=BASE/"xray-sync.candidate.json"
    staged_tun=BASE/"tun-sync.candidate.json"
    atomic(staged,safejson(candidate))
    atomic(staged_tun,safejson(next_tun))
    try:
        run_tests(xray,TRUSTED_TUN_BIN,str(staged),str(staged_tun))
        old_xray=XRAY_CONFIG.read_bytes()
        old_tun=TUN_CONFIG.read_bytes()
        new_xray=safejson(candidate)
        new_tun=safejson(next_tun)
        if new_xray==old_xray and new_tun==old_tun:
            healthy=check_and_heal(port) if loaded(LABEL_XRAY) else False
            print(json.dumps({"updated":False,"unchanged":True,
                              "encrypted_proxy_healthy":healthy}))
            return
        running_xray=loaded(LABEL_XRAY)
        running_tun=loaded(LABEL_TUN)
        if running_xray != running_tun:
            raise RuntimeError("PARTIAL_GATEWAY_STATE_NO_AUTO_ROLLOUT")
        u=pwd.getpwnam(USERNAME)
        atomic(BASE/"xray-gateway.rollback.json",old_xray)
        atomic(BASE/"singbox-gateway.rollback.json",old_tun)
        atomic(XRAY_CONFIG,new_xray)
        os.chown(XRAY_CONFIG,u.pw_uid,u.pw_gid)
        atomic(TUN_CONFIG,new_tun)
        try:
            if running_xray:
                if cmd(["/bin/launchctl","kickstart","-k",
                        "system/"+LABEL_XRAY],10).returncode!=0:
                    raise RuntimeError("XRAY_RESTART_FAILED")
            if running_tun and new_tun!=old_tun:
                # An endpoint IP change must refresh sing-box's direct-route
                # exclusions or the outbound could loop into itself.
                if cmd(["/bin/launchctl","kickstart","-k",
                        "system/"+LABEL_TUN],10).returncode!=0:
                    raise RuntimeError("TUN_RESTART_FAILED")
            if running_xray:
                deadline=time.monotonic()+18
                while time.monotonic()<deadline and not proxy_canary(port):
                    time.sleep(2)
                if not proxy_canary(port):
                    raise RuntimeError("UPDATED_ENDPOINT_TRAFFIC_FAILED")
        except Exception:
            atomic(XRAY_CONFIG,old_xray)
            os.chown(XRAY_CONFIG,u.pw_uid,u.pw_gid)
            atomic(TUN_CONFIG,old_tun)
            if running_xray:
                cmd(["/bin/launchctl","kickstart","-k","system/"+LABEL_XRAY],9)
            if running_tun:
                cmd(["/bin/launchctl","kickstart","-k","system/"+LABEL_TUN],9)
            raise
        print(json.dumps({"updated":True,"xray_restarted":running_xray,
                          "tun_restarted":running_tun and new_tun!=old_tun,
                          "traffic_checked":running_xray}))
    finally:
        staged.unlink(missing_ok=True);staged_tun.unlink(missing_ok=True)

def status():
    source=client_dir()
    xray,sing=binaries()
    payload={"host":socket.gethostname(),"bez_user_profile":(source/"config-smart.json").is_file(),
             "xray_binary":xray.is_file(),"singbox_binary":sing.is_file(),
             "gateway_prepared":XRAY_CONFIG.is_file(),
             "gateway_plist":(PREFS/(LABEL_XRAY+".plist")).exists(),
             "panel_token_provisioned":TOKEN.is_file(),
             "xray_system_running":False,"tun_system_running":False,
             "sync_system_running":False,"active_tun":False}
    if sys.platform=="darwin":
        r=cmd(["/sbin/route","-n","get","9.9.9.9"],4)
        payload["active_tun"]=re.search(r"interface:\s+utun[0-9]+",r.stdout)!=None
        payload["xray_system_running"]=loaded(LABEL_XRAY)
        payload["tun_system_running"]=loaded(LABEL_TUN)
        payload["sync_system_running"]=loaded(LABEL_SYNC)
    print(json.dumps(payload,sort_keys=True))

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("action",choices=["status","plan","install","start","stop","sync"])
    ap.add_argument("--config",help="For offline validated source config (no token in arguments)")
    args=ap.parse_args()
    try:
        if args.action=="status":status()
        elif args.action=="plan":
            conf=json.loads(Path(args.config).read_text()) if args.config else load_source_config()
            result,port=build_gateway_xray(conf)
            print(json.dumps({"eligible":True,"socks":port,
                "regional_balancers":len(result["routing"]["balancers"]),
                "pinned_endpoint_ips":len(endpoint_ipv4(result))}))
        elif args.action=="install":install(args.config)
        elif args.action=="start":start()
        elif args.action=="stop":stop()
        elif args.action=="sync":sync()
    except Exception as e:
        print(json.dumps({"ok":False,"error":str(e)[:180]}),file=sys.stderr)
        raise SystemExit(2)
if __name__=="__main__":main()
