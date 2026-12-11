#!/usr/bin/env python3
"""Bounded, config-only migration for the existing transparent HTTP auth gate.

Run on the VPS; no token is accepted on argv or emitted. --apply requires the
reviewed input SHA, validates nginx before reload and retains a private backup.
The dynamic DNS fallback preserves recovery after the pooled hostname's IP changes
on nginx 1.18 (which cannot dynamically resolve open-source upstream groups).
"""
import argparse
import datetime
import difflib
import hashlib
import os
from pathlib import Path
import re
import subprocess

PATH = Path('/etc/nginx/sites-available/smart-edge-transparent-http')
POOL = '''# vpn-panel HTTP authorization keepalive; DNS recovery remains below.
upstream vpn_smartdns_auth_keepalive {
    server dns.example.com:443;
    keepalive 2;
    keepalive_requests 100;
    keepalive_timeout 30s;
}
'''


def candidate(text):
    if 'upstream vpn_smartdns_auth_keepalive' in text:
        raise ValueError('already migrated; inspect current config rather than replay')
    pattern = r'(?m)^([ \t]*)location = /__smartdns_edge_auth \{\n(.*?)^\1\}'
    matches = list(re.finditer(pattern, text, re.S))
    if len(matches) != 1:
        raise ValueError('expected exactly one original internal auth location')
    m = matches[0]
    indent, body = m.group(1), m.group(2)
    required = [
        'internal;', 'proxy_ssl_server_name on;', 'proxy_pass https://dns.example.com/edge-auth?ip=$remote_addr;',
        'proxy_set_header X-Edge-Auth-Token ', 'proxy_cache smartdns_edge_auth;',
        'proxy_cache_key $remote_addr;', 'proxy_intercept_errors on;',
        'error_page 500 502 503 504 = @edge_auth_unreachable;',
        'proxy_connect_timeout 1s;', 'proxy_read_timeout 1s;',
    ]
    if any(body.count(s) != 1 for s in required):
        raise ValueError('auth gate differs from reviewed incident repair; refusing')
    base = body.replace('proxy_connect_timeout 1s;', 'proxy_connect_timeout 4s;')
    primary = base.replace('internal;', 'internal;\n' + indent + '    recursive_error_pages on;').replace(
        'proxy_pass https://dns.example.com/edge-auth?ip=$remote_addr;',
        'proxy_pass https://vpn_smartdns_auth_keepalive/edge-auth?ip=$remote_addr;')
    primary = primary.replace('proxy_ssl_server_name on;',
        'proxy_ssl_server_name on;\n' + indent + '    proxy_ssl_name dns.example.com;\n' +
        indent + '    proxy_http_version 1.1;\n' + indent + '    proxy_set_header Connection "";')
    primary = primary.replace('error_page 500 502 503 504 = @edge_auth_unreachable;',
        'error_page 500 503 = @edge_auth_unreachable;\n' + indent +
        '    error_page 502 504 = @smartdns_auth_dns_fallback;')
    fallback = base.replace('internal;', 'recursive_error_pages on;').replace('proxy_cache_key $remote_addr;', 'proxy_cache_key \"auth-dns:$remote_addr\";')
    replacement = (indent + 'location = /__smartdns_edge_auth {\n' + primary + indent + '}\n\n' +
        indent + '# Old nginx resolves pooled hosts at reload. A failed pool retries\n' +
        indent + '# through the original runtime resolver; neither path fails open.\n' +
        indent + 'location @smartdns_auth_dns_fallback {\n' + fallback + indent + '}')
    return POOL + '\n' + text[:m.start()] + replacement + text[m.end():]


def redacted(text):
    return re.sub(r'(proxy_set_header\s+X-Edge-Auth-Token\s+)[^;]+;', r'\1<protected>;', text)


def nginx(*args):
    p = subprocess.run(['nginx', *args], capture_output=True, timeout=20)
    if p.returncode:
        # nginx error text can include a full directive containing credentials.
        raise RuntimeError('nginx validation/reload failed; diagnostic withheld')


def main():
    os.umask(0o077)
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--apply', action='store_true')
    p.add_argument('--expected-sha256')
    a = p.parse_args()
    old = PATH.read_text()
    digest = hashlib.sha256(old.encode()).hexdigest()
    if a.expected_sha256 and digest != a.expected_sha256:
        raise SystemExit('config changed since review; no mutation')
    new = candidate(old)
    print('input-sha256=' + digest)
    print(''.join(difflib.unified_diff(redacted(old).splitlines(True),
        redacted(new).splitlines(True), fromfile='current', tofile='candidate')))
    if not a.apply:
        return
    if not a.expected_sha256:
        raise SystemExit('--apply requires --expected-sha256 from reviewed dry-run')
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%S.%fZ')
    backup = PATH.with_name(PATH.name + '.bak.keepalive.' + stamp)
    with backup.open('x') as f:
        f.write(old)
    backup.chmod(0o600)
    staged = PATH.with_name(PATH.name + '.pending.keepalive.' + stamp)
    staged.write_text(new)
    staged.chmod(0o600)
    # Recheck immediately before replacing to preserve another operator's write.
    if PATH.read_text() != old:
        staged.unlink()
        raise SystemExit('concurrent config write; no mutation')
    os.replace(staged, PATH)
    try:
        nginx('-t')
        nginx('-s', 'reload')
    except Exception:
        if PATH.read_text() == new:
            staged.write_text(old)
            staged.chmod(0o600)
            os.replace(staged, PATH)
            nginx('-t')
            nginx('-s', 'reload')
        raise
    print('activated; private rollback backup=' + str(backup))


if __name__ == '__main__':
    main()
