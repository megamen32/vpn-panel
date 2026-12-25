#!/usr/bin/env python3
"""Change only the DE direct H2 client fingerprint after the 4G Chrome/Firefox ABA.

Uses the existing protected secure config. No UUID/token is accepted or printed.
Restart autovpnallowip.service after --apply to synchronize the live catalog.
"""
import argparse
import copy
import datetime
import hashlib
import json
import os
from pathlib import Path


def fixture_operator(path, args):
    """Delegate only a disposable typed operation; never read the live path."""
    import re
    import subprocess
    binary = Path(os.environ.get("VPN_PANEL_SECURE_FIXTURE_OPERATOR", ""))
    if (path.name != "secure.json" or not path.is_absolute()
            or not binary.is_absolute() or binary.name != "secure_fingerprint_operator_fixture"
            or not binary.is_file() or binary.resolve() != binary):
        raise SystemExit("secure fingerprint fixture operator denied")
    def invoke(command, *extra):
        result = subprocess.run([str(binary), command, str(path.parent), *extra],
            capture_output=True, text=True, timeout=10,
            env={"PATH":"/usr/bin:/bin", "HOME":str(path.parent)})
        if result.returncode or len(result.stdout)>4096:
            raise SystemExit("secure fingerprint fixture operator denied")
        receipt = json.loads(result.stdout)
        if (set(receipt) != {"status","revision","changed","fixtureOnly"} or receipt["fixtureOnly"] is not True
                or type(receipt["changed"]) is not bool
                or not re.fullmatch(r"[a-f0-9]{64}",receipt["revision"])):
            raise SystemExit("secure fingerprint fixture operator denied")
        return receipt
    if args.rollback_fixture:
        if args.apply or not all(re.fullmatch(r"[a-f0-9]{64}",v) for v in args.rollback_fixture):
            raise SystemExit("secure fingerprint fixture operator denied")
        receipt=invoke("rollback",*args.rollback_fixture)
        if receipt["status"]!="rolled-back":
            raise SystemExit("secure fingerprint fixture operator denied")
        print("fixture rollback confirmed")
        return
    observed=invoke("inspect")
    if observed["status"]=="unchanged":
        print("unchanged: DE H2 already uses Firefox")
        return
    if observed["status"]!="reviewed":
        raise SystemExit("secure fingerprint fixture operator denied")
    print("reviewed: DE H2 query.fp chrome -> firefox; all other fields unchanged")
    print("input-sha256="+observed["revision"])
    if args.apply:
        result=invoke("apply",observed["revision"])
        if result["status"]!="applied":
            raise SystemExit("secure fingerprint fixture operator denied")
        print("fixture applied; protected digest backup committed")

def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--apply', action='store_true')
    parser.add_argument('--rollback-fixture', nargs=2, metavar=('BACKUP_SHA', 'EXPECTED_POST_SHA'))
    args = parser.parse_args()
    path = Path(os.environ.get('VPN_PANEL_SECURE_CONFIG', '/etc/vpn-panel/secure.json'))
    if os.environ.get("VPN_PANEL_LEGACY_SECURE_FIXTURE") == "1":
        fixture_operator(path,args)
        return
    if args.rollback_fixture:
        raise SystemExit("fixture rollback requires disposable owner")
    before = path.read_bytes()
    stat = path.stat()
    secure = json.loads(before)
    nodes = [n for n in secure['nodes'] if n['id'] == 'de-xhttp-h2']
    if len(nodes) != 1:
        raise SystemExit('Expected one DE H2 endpoint; no mutation')
    node = nodes[0]
    query = node.get('query', {})
    if query.get('fp') == 'firefox':
        print('unchanged: DE H2 already uses Firefox')
        return
    if (node['port'] != 28443 or query.get('type') != 'xhttp'
            or query.get('security') != 'tls' or query.get('fp') != 'chrome'):
        raise SystemExit('Endpoint differs from reviewed Chrome baseline; no mutation')
    previous = copy.deepcopy(secure)
    query['fp'] = 'firefox'
    normalized = copy.deepcopy(secure)
    next(n for n in normalized['nodes'] if n['id'] == 'de-xhttp-h2')['query']['fp'] = 'chrome'
    assert normalized == previous
    print('reviewed: DE H2 query.fp chrome -> firefox; all other fields unchanged')
    print('input-sha256=' + hashlib.sha256(before).hexdigest())
    if not args.apply:
        return
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%S.%fZ')
    backup = path.with_name('secure.before-de-h2-fingerprint-' + stamp + '.json')
    with backup.open('xb') as f:
        f.write(before)
    backup.chmod(0o600)
    os.chown(backup, stat.st_uid, stat.st_gid)
    candidate = path.with_name('secure.de-h2-fingerprint-' + stamp + '.pending')
    with candidate.open('x') as f:
        json.dump(secure, f, indent=2, ensure_ascii=False)
        f.write('\n')
    candidate.chmod(0o600)
    os.chown(candidate, stat.st_uid, stat.st_gid)
    if path.read_bytes() != before:
        candidate.unlink()
        raise SystemExit('Concurrent secure config change; no mutation')
    os.replace(candidate, path)
    assert json.loads(path.read_bytes()) == secure
    print('applied; protected backup=' + str(backup))
    print('activate with config-only autovpnallowip.service restart; VPS transports unchanged')


if __name__ == '__main__':
    main()
