#!/usr/bin/env python3
"""Bounded runtime acceptance, with no published ports for candidate checks."""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time


DNS_PROBE = r'''
import ipaddress, json, secrets, socket, struct, sys
host, port, qtype, transport = sys.argv[1:]
ident=secrets.randbits(16)
question=b''.join(bytes([len(label)])+label.encode() for label in 'example.com'.split('.'))+b'\0'+struct.pack('!HH',int(qtype),1)
query=struct.pack('!HHHHHH',ident,0x100,1,0,0,0)+question
family=socket.AF_INET6 if ':' in host else socket.AF_INET
with socket.socket(family,socket.SOCK_DGRAM if transport=='udp' else socket.SOCK_STREAM) as sock:
 sock.settimeout(4)
 sock.connect((host,int(port)))
 if transport=='udp':
  sock.send(query); response=sock.recv(65535)
 else:
  sock.sendall(struct.pack('!H',len(query))+query)
  def read(n):
   data=b''
   while len(data)<n:
    part=sock.recv(n-len(data))
    if not part:raise RuntimeError('truncated DNS TCP frame')
    data+=part
   return data
  response=read(struct.unpack('!H',read(2))[0])
if len(response)<12:raise RuntimeError('short DNS response')
rid,flags,questions,answers,_,_=struct.unpack('!HHHHHH',response[:12])
if rid!=ident or not flags&0x8000 or flags&0x780f or flags&0x200 or questions!=1:
 raise RuntimeError('DNS acceptance failed')
def name_at(offset):
 labels=[]; seen=set(); end=None
 while True:
  if offset>=len(response) or offset in seen:raise RuntimeError('invalid DNS name')
  seen.add(offset); length=response[offset]; offset+=1
  if length&0xc0==0xc0:
   if offset>=len(response):raise RuntimeError('short DNS name pointer')
   if end is None:end=offset+1
   offset=((length&0x3f)<<8)|response[offset]
   continue
  if length>63 or offset+length>len(response):raise RuntimeError('invalid DNS label')
  if length==0:return '.'.join(labels).lower(),end if end is not None else offset
  labels.append(response[offset:offset+length].decode('ascii')); offset+=length
question_name,offset=name_at(12)
if offset+4>len(response) or question_name!='example.com' or struct.unpack('!HH',response[offset:offset+4])!=(int(qtype),1):
 raise RuntimeError('response question does not match the direct control query')
offset+=4; addresses=[]; aliases={}
for _ in range(answers):
 owner,offset=name_at(offset)
 if offset+10>len(response):raise RuntimeError('short DNS answer header')
 kind,cls,ttl,size=struct.unpack('!HHIH',response[offset:offset+10]); offset+=10
 end=offset+size
 if end>len(response):raise RuntimeError('short DNS answer data')
 if cls==1 and kind==1:
  if size!=4:raise RuntimeError('invalid IPv4 answer length')
  addresses.append((owner,ipaddress.IPv4Address(response[offset:end])))
 elif cls==1 and kind==5:
  target,consumed=name_at(offset)
  if consumed!=end:raise RuntimeError('invalid CNAME answer length')
  aliases[owner]=target
 offset=end
if int(qtype)==1:
 owners={'example.com'}
 for _ in range(len(aliases)):
  owners.update(target for owner,target in aliases.items() if owner in owners)
 relevant=[address for owner,address in addresses if owner in owners]
 real=[address for address in relevant if address.is_global and not address.is_multicast and not address.is_reserved]
 if not real or any(str(address)=='203.0.113.1' for address in relevant):
  raise RuntimeError('direct control query requires a real global IPv4 answer')
print(json.dumps({'rcode':flags&15,'answers':answers,'transport':transport,'qtype':int(qtype)}))
'''


class GateError(RuntimeError):
    pass


def command(argv, timeout=15, stdin=None):
    return subprocess.run(argv, input=stdin, capture_output=True, text=True, timeout=timeout)


class RuntimeGate:
    def __init__(self, args):
        self.args = args
        self.phase = "prepare"
        self.name = args.container
        self.owned = False
        self.work = None
        self.readiness_deadline = None
        self.results = {}
        self.diagnostics = args.diagnostics
        self.diagnostics.mkdir(parents=True, mode=0o700, exist_ok=True)
        os.chmod(self.diagnostics, 0o700)

    def set_phase(self, phase):
        self.phase = phase
        print(f"STANDBY_PHASE runtime:{phase}", file=sys.stderr, flush=True)

    def run(self, argv, timeout=15, stdin=None):
        result = command(argv, timeout=timeout, stdin=stdin)
        self.results[self.phase] = {"exit": result.returncode, "stdout": result.stdout, "stderr": result.stderr}
        if result.returncode:
            raise GateError(f"command exited {result.returncode}")
        return result.stdout

    def inspect(self):
        return json.loads(self.run(["docker", "inspect", self.name]))[0]

    def probe(self, argv, timeout=15, stdin=None, expected=None):
        # A healthy listener can precede usable transport. Retry only bounded
        # readiness probes; every required probe must still succeed.
        for attempt in range(1, 4):
            remaining = self.readiness_deadline - time.monotonic()
            if remaining <= 0:
                raise GateError("overall readiness deadline exceeded")
            print(f"STANDBY_PROBE phase={self.phase} attempt={attempt}", file=sys.stderr, flush=True)
            try:
                output = self.run(argv, timeout=min(timeout, remaining), stdin=stdin)
                if expected is not None and output.strip() != expected:
                    raise GateError("unexpected HTTP status " + output.strip()[:3])
                return output
            except (GateError, subprocess.SubprocessError):
                if attempt == 3 or self.readiness_deadline - time.monotonic() <= 2:
                    raise
                time.sleep(2)

    def start_isolated(self):
        self.set_phase("isolated-start")
        self.work = Path(tempfile.mkdtemp(prefix="standby-runtime-", dir=self.args.data.parent))
        for filename in ("config.json", "options.json", "singbox.json", "proxy-users.json"):
            shutil.copyfile(self.args.data / filename, self.work / filename)
            os.chmod(self.work / filename, 0o600)
        options = json.loads((self.work / "options.json").read_text())
        # These addresses exist only in the candidate's isolated namespace.
        options.update(dns_listen_host="0.0.0.0", edge_listen_host="0.0.0.0")
        (self.work / "options.json").write_text(json.dumps(options) + "\n")
        self.name = "vpn-smart-edge-check-" + self.work.name.removeprefix("standby-runtime-")
        self.owned = True
        self.run(["docker", "run", "-d", "--name", self.name, "--network", "bridge", "--restart", "no",
                  "--memory", "2g", "--memory-swap", "2g", "--cpus", "4", "--pids-limit", "256",
                  "--label", "io.bezrabotnyi.owner=vpn-panel-standby-runtime-check",
                  "-v", str(self.work) + ":/data", self.args.image], timeout=30)

    def check(self):
        if self.args.isolated:
            self.start_isolated()
        self.set_phase("health")
        deadline = time.monotonic() + 60
        while True:
            inspected = self.inspect()
            state = inspected["State"]
            if state.get("Health", {}).get("Status") == "healthy":
                break
            if state["Status"] != "running" or inspected.get("RestartCount", 0) >= 3:
                raise GateError("candidate stopped or repeatedly restarted")
            if time.monotonic() >= deadline:
                raise GateError("container health deadline exceeded")
            time.sleep(2)
        if inspected["Image"] != self.args.image:
            raise GateError("container image does not match prepared candidate")
        self.set_phase("read-options")
        options = json.loads(self.run(["docker", "exec", self.name, "cat", "/data/options.json"]))
        dns_host = options["dns_listen_host"]
        edge_host = options["edge_listen_host"]
        dns_host = "127.0.0.1" if dns_host in ("", "0.0.0.0") else "::1" if dns_host == "::" else dns_host
        edge_host = "127.0.0.1" if edge_host in ("", "0.0.0.0") else "::1" if edge_host == "::" else edge_host
        self.readiness_deadline = time.monotonic() + 60
        for transport in ("udp", "tcp"):
            for label, qtype in (("A", 1), ("AAAA", 28), ("HTTPS", 65)):
                self.set_phase(f"dns-{transport}-{label}")
                self.probe(["docker", "exec", "-i", self.name, "python3", "-", dns_host,
                          str(options["dns_port"]), str(qtype), transport], stdin=DNS_PROBE, timeout=8)
        for label, host, path, expected in (("minimax", "account.minimax.io", "/", "200"),
                                             ("gstatic", "www.gstatic.com", "/generate_204", "204")):
            self.set_phase("https-" + label)
            self.probe(["docker", "exec", self.name, "curl", "--noproxy", "*", "-4", "-sS",
                               "-o", "/dev/null", "-w", "%{http_code}", "--connect-timeout", "4", "--max-time", "15",
                               "--connect-to", f"{host}:443:{edge_host}:{options['edge_port']}",
                               f"https://{host}{path}"], timeout=20, expected=expected)
        self.set_phase("policy-status")
        status = json.loads(self.probe(["docker", "exec", self.name, "python3", "/usr/bin/apply-smartdns-policy.py", "--status"]))
        required = {"policy-revision", "direct-fallback-dot", "dnssec-edns-cache"}
        if status.get("ok") is not True or status.get("appliedPolicyRevision") != self.args.expected_revision:
            raise GateError("resolver did not acknowledge the exact prepared policy revision")
        if not required.issubset(set(status.get("capabilities", []))):
            raise GateError("resolver lacks required release capabilities")
        for field, prefix in (("directDns", "direct_dns"), ("fallbackDns", "fallback_dns")):
            expected = {"host": options[prefix + "_host"], "port": options[prefix + "_port"], "timeoutMs": options[prefix + "_timeout_ms"]}
            if status.get(field) != expected:
                raise GateError(f"{field} does not match target-owned options")
        if status.get("fallbackEnabled") != options["fallback_dns_enabled"]:
            raise GateError("fallback enablement does not match target-owned options")
        self.set_phase("final-identity")
        if self.inspect()["Image"] != self.args.image:
            raise GateError("candidate identity changed during acceptance")
        return {"ok": True, "image": self.args.image, "isolated": self.args.isolated,
                "appliedPolicyRevision": status["appliedPolicyRevision"], "rulesCount": status.get("rulesCount"),
                "directDns": status["directDns"], "fallbackDns": status["fallbackDns"],
                "fallbackEnabled": status["fallbackEnabled"]}

    def save_diagnostics(self, success):
        # Capture before the caller rolls back or this helper removes its candidate.
        if self.name:
            for filename, argv in (("container.log", ["docker", "logs", "--tail", "250", self.name]),
                                   ("container-inspect.json", ["docker", "inspect", self.name])):
                try:
                    result = command(argv, timeout=10)
                    path = self.diagnostics / filename
                    path.write_text(result.stdout + result.stderr)
                    os.chmod(path, 0o600)
                except (OSError, subprocess.SubprocessError):
                    pass
        path = self.diagnostics / "runtime-result.json"
        path.write_text(json.dumps({"ok": success, "phase": self.phase, "results": self.results}, indent=2) + "\n")
        os.chmod(path, 0o600)

    def cleanup(self):
        if self.owned:
            result = command(["docker", "rm", "-f", self.name], timeout=20)
            if result.returncode:
                raise GateError("isolated candidate cleanup failed; inspect the owned check container")
        if self.work:
            shutil.rmtree(self.work)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", required=True)
    parser.add_argument("--expected-revision", required=True)
    parser.add_argument("--diagnostics", type=Path, required=True)
    parser.add_argument("--data", type=Path)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--isolated", action="store_true")
    mode.add_argument("--container")
    args = parser.parse_args(argv)
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", args.image) or not re.fullmatch(r"[0-9a-f]{64}", args.expected_revision):
        parser.error("image and policy revision must be immutable identifiers")
    if args.isolated and args.data is None:
        parser.error("isolated checks require private candidate data")
    os.umask(0o077)
    gate = RuntimeGate(args)
    success = False
    result = None
    try:
        result = gate.check()
        success = True
    except (GateError, OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        print(f"STANDBY_FAILURE phase=runtime:{gate.phase} reason={type(error).__name__} diagnostics={gate.diagnostics}", file=sys.stderr)
    finally:
        try:
            gate.save_diagnostics(success)
        finally:
            try:
                gate.cleanup()
            except (GateError, OSError, subprocess.SubprocessError):
                success = False
                print(f"STANDBY_FAILURE phase=runtime:cleanup diagnostics={gate.diagnostics}", file=sys.stderr)
    if success:
        print("STANDBY_RUNTIME_RECEIPT " + json.dumps(result, sort_keys=True))
    return 0 if success else 1


if __name__ == "__main__":
    def interrupted(signum, frame):
        raise GateError("runtime check interrupted")
    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGINT, interrupted)
    raise SystemExit(main())
