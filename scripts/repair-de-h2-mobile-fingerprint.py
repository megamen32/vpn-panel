#!/usr/bin/env python3
# REMOVE_AFTER(2027-03-30): a one-time repair of October 2026. Nothing replaces it.
"""Change only the DE direct H2 client fingerprint after the 4G Chrome/Firefox ABA.

Uses the existing protected secure config. No UUID/token is accepted or printed.
Restart bez-panel-server.service after --apply to synchronize the live catalog.
"""
import argparse
import copy
import datetime
import hashlib
import json
import os
from pathlib import Path


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--apply', action='store_true')
    args = parser.parse_args()
    path = Path(os.environ.get('VPN_PANEL_SECURE_CONFIG', '/etc/vpn-panel/secure.json'))
    if args.apply and path.is_symlink():
        raise SystemExit("Legacy writer disabled for linked secure config")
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
    print('activate with config-only bez-panel-server.service restart; VPS transports unchanged')


if __name__ == '__main__':
    main()
