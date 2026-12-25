#!/usr/bin/env python3
"""Register the managed three-server fleet without printing transport credentials."""
import json, os, pathlib, sys, datetime

def fixture_operator():
    # Branch before any registry, real secure, or historical SSH-key read.
    import subprocess
    path = pathlib.Path(os.environ.get("VPN_PANEL_SECURE_CONFIG", ""))
    operator = pathlib.Path(os.environ.get("VPN_PANEL_SECURE_FIXTURE_OPERATOR", ""))
    if (path.name != "secure.json" or path.parent.parent != pathlib.Path("/tmp")
            or not path.parent.name.startswith("bezvpn-legacy-fence-")
            or not operator.is_absolute() or operator.name != "secure_fleet_operator_fixture"
            or not operator.is_file()):
        raise SystemExit("secure fleet fixture operator denied")
    args = sys.argv[1:]
    def invoke(mode, revisions, selected):
        try:
            r = subprocess.run([str(operator), mode, str(path.parent), *revisions, *selected],
                capture_output=True, timeout=10, env={"PATH":"/usr/bin:/bin", "HOME":str(path.parent)})
            if r.returncode != 0:
                raise ValueError()
            value = json.loads(r.stdout)
            if value.get("fixtureOnly") is not True:
                raise ValueError()
            for field in ("revision", "candidateRevision"):
                if field in value and (len(value[field]) != 64 or any(c not in "0123456789abcdef" for c in value[field])):
                    raise ValueError()
            return value
        except (OSError, ValueError, TypeError, subprocess.TimeoutExpired):
            raise SystemExit("secure fleet fixture operator denied")
    if args and args[0] == "--rollback-fixture":
        if len(args) < 3 or invoke("rollback", args[1:3], args[3:]).get("status") != "rolled-back":
            raise SystemExit("secure fleet fixture operator denied")
        print("fixture rollback confirmed")
        return
    observed = invoke("inspect", [], args)
    if observed["status"] == "unchanged":
        print("fleet registration unchanged")
        return
    if observed["status"] != "reviewed":
        raise SystemExit("secure fleet fixture operator denied")
    applied = invoke("apply", [observed["revision"], observed["candidateRevision"]], args)
    if applied["status"] != "applied":
        raise SystemExit("secure fleet fixture operator denied")
    print("fixture fleet applied; protected digest backup committed")

if os.environ.get("VPN_PANEL_LEGACY_SECURE_FIXTURE") == "1":
    fixture_operator()
    raise SystemExit(0)

root = pathlib.Path(__file__).resolve().parent.parent
fleet = json.loads((root / 'deploy/vpn-fleet.json').read_text())
path = pathlib.Path(os.environ.get('VPN_PANEL_SECURE_CONFIG', '/etc/vpn-panel/secure.json'))
before = path.read_bytes()
stat = path.stat()
secure = json.loads(before)
servers = secure.setdefault('vps_list', [])
if not any(v.get('host') in ['192.0.2.16', 'fi-vpn.example.com'] for v in servers):
    servers.append(dict(id='finland-helsinki', host='192.0.2.16', port=22,
        username='root', label='Finland Helsinki VPN', password='', passphrase='',
        private_key=pathlib.Path('/home/vpnuser/.ssh/id_rsa').read_text()))

enabled = set(sys.argv[1:])
allowed = {t['endpoint'] for t in fleet.values()} | {'de-xhttp-h2'}
if not enabled <= allowed:
    raise SystemExit('unknown endpoint selection')
for target in fleet.values():
    if target['endpoint'] not in enabled:
        continue
    node = next((n for n in secure['nodes'] if n['id'] == target['endpoint']), None)
    values = dict(id=target['endpoint'], label=target['label'] + ' · Hysteria2', enabled=True,
        public_catalog=True, kind='hysteria2', address=target['address'], port=24443,
        sni=target['domain'], query={'sni': target['domain']}, profiles=[target['endpoint']])
    if node is None:
        secure['nodes'].append(values)
    else:
        node.update(values)
if 'de-xhttp-h2' in enabled:
    node = next(n for n in secure['nodes'] if n['id'] == 'de-xhttp-h2')
    node.update(enabled=True, public_catalog=True)

after = (json.dumps(secure, indent=2, ensure_ascii=False) + '\n').encode()
if json.loads(before) == secure:
    print('fleet registration unchanged')
    raise SystemExit(0)
if path.read_bytes() != before:
    raise SystemExit('secure configuration changed concurrently; retry')
backup = path.with_name('secure.before-fleet-' + datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%S') + '.json')
backup.write_bytes(before); backup.chmod(0o600); os.chown(backup, stat.st_uid, stat.st_gid)
candidate = path.with_name('secure.fleet-candidate.json')
candidate.write_bytes(after); candidate.chmod(0o600); os.chown(candidate, stat.st_uid, stat.st_gid)
os.replace(candidate, path)
print('Finland registered; selected endpoints:', ','.join(sorted(enabled)) or 'unchanged')
