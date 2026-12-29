"""Remote SSH adapter. Receive private data exclusively on stdin."""
import datetime
import json
import os
from pathlib import Path
import subprocess
import sys

os.umask(0o077)
payload = json.load(sys.stdin)
root = Path('/etc/vpn-panel')
root.mkdir(mode=0o700, exist_ok=True)
dest = root / 'hysteria2.json'
candidate = root / 'hysteria2.candidate.json'
unit = Path('/etc/systemd/system/vpn-hysteria2.service')
body = json.dumps(payload['config'], sort_keys=True, indent=2) + '\n'


def control(*args):
    subprocess.run(['systemctl', *args], capture_output=True, check=True)


def restore(path, previous, mode):
    if previous is None:
        path.unlink(missing_ok=True)
    else:
        path.write_bytes(previous)
        path.chmod(mode)


previous = dest.read_bytes() if dest.exists() else None
old_unit = unit.read_bytes() if unit.exists() else None
changed = previous != body.encode() or old_unit != payload['unit'].encode()
if changed:
    try:
        candidate.write_text(body)
        candidate.chmod(0o600)
        check = subprocess.run(['/usr/local/bin/xray', 'run', '-test', '-config', str(candidate)],
                               capture_output=True)
        if check.returncode:
            sys.exit(os.EX_DATAERR)
        if previous is not None:
            stamp = datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%S%f')
            backup = root / f'hysteria2.backup-{stamp}.json'
            backup.write_bytes(previous)
        os.replace(candidate, dest)
    finally:
        candidate.unlink(missing_ok=True)

try:
    if changed:
        unit.write_text(payload['unit'])
        unit.chmod(0o644)
        control('daemon-reload')
        control('restart', 'vpn-hysteria2')
    control('enable', 'vpn-hysteria2')
    control('start', 'vpn-hysteria2')
except (OSError, subprocess.CalledProcessError):
    if changed:
        if old_unit is None:
            subprocess.run(['systemctl', 'disable', '--now', 'vpn-hysteria2'], capture_output=True)
        restore(dest, previous, 0o600)
        restore(unit, old_unit, 0o644)
        control('daemon-reload')
        if previous is not None and old_unit is not None:
            control('restart', 'vpn-hysteria2')
    raise
print('updated' if changed else 'unchanged')
