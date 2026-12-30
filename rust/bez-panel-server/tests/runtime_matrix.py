"""Check live Axum dispatch against the public HTTP contract."""
from http.client import HTTPConnection
import json
from pathlib import Path
import re
import socket

def internal_address():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()


def request(address, method, path, key=None):
    conn = HTTPConnection(*address, timeout=5)
    try:
        headers = {'Authorization': 'Bearer ' + key} if key else {}
        conn.request(method, path, headers=headers)
        response = conn.getresponse()
        return response.status, response.read()
    finally:
        conn.close()


def check_routes(address, internal):
    public = (address,)
    sync = '/api/internal/smart-dns/clients'
    for listener in (public, internal):
        assert request(listener, 'GET', sync)[0] == 401
        code, body = request(listener, 'GET', sync, 'synthetic')
        assert code == 200 and json.loads(body)['clients'] == []
    assert request(internal, 'POST', sync, 'synthetic')[0] == 405
    inventory = Path(__file__).with_name('routes.txt').read_text().splitlines()
    assert len(set(inventory)) == len(inventory) == 147
    failures = []
    for row in inventory:
        method, template = row.split()
        path = re.sub(r':\w+', 'fixture', template)
        code, _ = request(public, method, path)
        # Missing token/file can legitimately return 404. Axum still rejects
        # an unsupported verb on that registered path with 405.
        if code == 405 or (code == 404 and request(public, 'OPTIONS', path)[0] != 405):
            failures.append(('public', method, template, code))
        if template != sync and request(internal, method, path, 'synthetic')[0] != 404:
            failures.append(('internal leak', method, template))
        print(method, template, code)
    print(f'{len(inventory)} public registrations; internal GET {sync}', flush=True)
    assert not failures, failures
