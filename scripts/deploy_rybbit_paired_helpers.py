import subprocess
import base64
import csv
import io

from importlib.machinery import SourceFileLoader

HAOS_APPLY = SourceFileLoader('stats_route', '/home/vpnuser/apps/vpn-panel/scripts/deploy-haos-rybbit-stats.py').load_module().EDGE

ROUTER_APPLY = r'''set -eu
cfg=/etc/haproxy-became.cfg
old=$(sha256sum "$cfg" | cut -d' ' -f1)
[ "$old" = "$1" ] || { echo concurrent-router-change >&2; exit 1; }
tmp=$(mktemp /etc/rybbit-haproxy.XXXXXX)
trap 'rm -f "$tmp"' EXIT
cat > "$tmp" <<'RYBBIT_CONFIG_END'
@@CONTENT@@RYBBIT_CONFIG_END
haproxy -c -f "$tmp" >/dev/null
cp -p "$cfg" "$cfg.$2.before"
[ "$(sha256sum "$cfg" | cut -d' ' -f1)" = "$1" ] || { echo concurrent-router-change >&2; exit 1; }
mv "$tmp" "$cfg"
if ! /etc/init.d/haproxy-became reload; then
  cp -p "$cfg.$2.before" "$cfg"
  /etc/init.d/haproxy-became reload
  exit 1
fi
'''


def direct_probe(marker):
    ssh = ['sudo', '-u', 'vpnuser', 'ssh', '-T', '-o', 'BatchMode=yes', '-o', 'IdentitiesOnly=yes', '-o',
           'StrictHostKeyChecking=yes', '-o', 'ConnectTimeout=5', '-o',
           'UserKnownHostsFile=/home/vpnuser/.ssh/gptadmin_airlockrun_known_hosts',
           '-i', '/home/vpnuser/.ssh/gptadmin_airlockrun_ru_ed25519', 'gptadmin-admin@airlockrun.ru']
    cmd = "curl --noproxy '*' --http1.1 -H 'Connection: close' -H 'Host: stats.airlockrun.ru' -sS --max-time 8 -w '\\nstatus=%{http_code} tls=%{ssl_verify_result} peer=%{remote_ip}\\n' 'https://stats.airlock.example.com/api/health?probe=" + marker + "'"
    r = subprocess.run(ssh + [cmd], capture_output=True, text=True, timeout=15)
    print('fresh direct', marker, 'exit', r.returncode, 'result', repr(r.stdout[-250:]), flush=True)
    return r.returncode == 0 and r.stdout.strip().startswith('OK\nstatus=200 tls=0 ')


def probe():
    ssh = ['sudo', '-u', 'vpnuser', 'ssh', '-T', '-o', 'BatchMode=yes', '-o', 'IdentitiesOnly=yes', '-o',
           'StrictHostKeyChecking=yes', '-o', 'ConnectTimeout=5', '-o',
           'UserKnownHostsFile=/home/vpnuser/.ssh/gptadmin_airlockrun_known_hosts',
           '-i', '/home/vpnuser/.ssh/gptadmin_airlockrun_ru_ed25519', 'gptadmin-admin@airlockrun.ru']
    command = "set -eu; body=$(curl --noproxy '*' --http1.1 -H 'Connection: close' -fsS --max-time 8 https://stats.airlockrun.ru/api/health); [ \"$body\" = OK ]; curl --noproxy '*' -sS -o /dev/null -w '%{http_code} %{ssl_verify_result}\\n' --max-time 8 https://airlock.example.com/"
    result = subprocess.run(ssh + [command], capture_output=True, text=True, timeout=25)
    if result.returncode or result.stdout.splitlines() != ['200 0']:
        raise RuntimeError('VPS public/sibling probe failed: ' + repr(result.stdout))
    r = subprocess.run(['sudo','-u','vpnuser','ssh','-o','BatchMode=yes','-o','ConnectTimeout=5','vpnuser@10.77.0.40', 'curl --noproxy "*" --connect-to stats.airlock.example.com:443:10.77.0.11:443 -sS -o /dev/null -w "%{http_code}" --max-time 8 https://stats.airlock.example.com/api/health'], capture_output=True,text=True,timeout=15)
    if r.returncode or r.stdout != '403':
        raise RuntimeError('disallowed origin client did not receive 403')


def counters():
    code = '''import socket\ns=socket.socket(socket.AF_UNIX);s.connect("/tmp/public-entry.sock");s.sendall(b"show stat\\n");s.shutdown(socket.SHUT_WR)\nb=b""\nwhile True:\n x=s.recv(65536)\n if not x:break\n b+=x\nprint(b.decode())'''
    encoded = base64.b64encode(code.encode()).decode()
    command = "docker exec app_local_bezrabotnyi_recovery_haproxy python3 -c 'exec(__import__(\"base64\").b64decode(\"" + encoded + "\"))'"
    r = subprocess.run(['sudo','-u','vpnuser','ssh','-p','2228','-o','BatchMode=yes','-o','ConnectTimeout=5','root@10.77.0.12',command],capture_output=True,text=True,timeout=15,check=True)
    return {row[0]: int(row[7]) for row in csv.reader(io.StringIO(r.stdout)) if len(row)>7 and row[1]=='BACKEND' and row[0] in ('router_proxy_demux','be_100_https','be_local_tls','be_100_http') and row[7].isdigit()}


def generations():
    router = subprocess.run(['sudo','-u','vpnuser','ssh','-o','BatchMode=yes','-o','ConnectTimeout=5','root@10.77.0.10','ps w'],capture_output=True,text=True,timeout=12,check=True).stdout
    haos = subprocess.run(['sudo','-u','vpnuser','ssh','-p','2228','-o','BatchMode=yes','-o','ConnectTimeout=5','root@10.77.0.12','docker exec app_local_bezrabotnyi_recovery_haproxy ps ww'],capture_output=True,text=True,timeout=12,check=True).stdout
    router = ','.join(sorted(line.split()[0] for line in router.splitlines() if 'haproxy -sf ' in line and '/etc/haproxy-became.cfg' in line))
    haos = ','.join(sorted(line.split()[0] for line in haos.splitlines() if 'haproxy -sf ' in line and '/data/haproxy.cfg' in line))
    if not router or not haos:
        raise RuntimeError('cannot identify HAProxy worker generations')
    return router.strip(), haos.strip()
