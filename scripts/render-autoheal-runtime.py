#!/usr/bin/env python3
"""Render private Xray autoheal artifacts without modifying the relay."""
import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile

SOURCE = '/etc/vpn-panel/xray-relay/config.json'
XRAY = '/usr/local/bin/xray'
PORTS = {'us': 21180, 'de': 21184, 'fi': 21186}
FI_SSH = {'id': 'to-fi-ssh-via-us', 'country': 'FI', 'socksHost': '127.0.0.1', 'socksPort': 14220}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def country(tag):
    match = re.match(r'^to-(de|us|fi)-.+', tag or '')
    return match.group(1) if match else None


def auto_tag(tag):
    return tag == 'to-us-proxy5-auto' or bool(re.fullmatch(r'to-(?:de|us|fi)-geo-auto', tag or ''))


def render(source, stage_routing=False, fi_ssh_via_us=False):
    by_tag = {}
    for outbound in source['outbounds']:
        tag = outbound.get('tag')
        if not isinstance(tag, str) or not tag or tag in by_tag:
            raise ValueError('outbound tags must be unique and nonempty')
        by_tag[tag] = outbound
    selected = [o for o in source['outbounds'] if country(o['tag']) and not auto_tag(o['tag'])
                and o['tag'] != 'to-fi-ssh-dialer']  # dependency only, never a candidate/listener
    if fi_ssh_via_us and (FI_SSH['id'] in by_tag or any(i.get('port') == FI_SSH['socksPort'] for i in source.get('inbounds', []))):
        raise ValueError('FI SSH candidate conflicts with source')
    if fi_ssh_via_us and len(selected) + 1 > 32:
        raise ValueError('too many VPS candidates')
    if not selected:
        raise ValueError('no country transports found')
    ordered, visited, visiting = [], set(), set()

    def visit(tag):
        if tag in visiting:
            raise ValueError('cyclic dialerProxy dependency')
        if tag in visited:
            return
        if tag not in by_tag or auto_tag(tag):
            raise ValueError('missing or forbidden dialerProxy dependency')
        visiting.add(tag)
        outbound = by_tag[tag]
        dep = outbound.get('streamSettings', {}).get('sockopt', {}).get('dialerProxy')
        if dep is not None:
            if not isinstance(dep, str) or not dep:
                raise ValueError('invalid dialerProxy dependency')
            visit(dep)
        visiting.remove(tag)
        visited.add(tag)
        ordered.append(copy.deepcopy(outbound))

    for item in selected:
        visit(item['tag'])
    if len(selected) > 65536 - 21200:
        raise ValueError('too many transports')
    candidates, inbounds, rules = [], [], []
    primary_by_country = set()
    for index, item in enumerate(selected):
        tag, port = item['tag'], 21200 + index + int(fi_ssh_via_us and 21200 <= FI_SSH['socksPort'] <= 21200 + index)
        region = country(tag)
        if tag.endswith('-tailnet'):
            tier = 1
        elif region not in primary_by_country:
            tier = 0
            primary_by_country.add(region)
        else:
            tier = 2
        inbound_tag = f'autoheal-transport-{index}'
        candidates.append({'id': tag, 'country': region.upper(), 'socksHost': '127.0.0.1',
                           'socksPort': port, 'failoverTier': tier})
        inbounds.append({'tag': inbound_tag, 'listen': '127.0.0.1', 'port': port, 'protocol': 'socks', 'settings': {'auth': 'noauth', 'udp': False}})
        rules.append({'type': 'field', 'inboundTag': [inbound_tag], 'outboundTag': tag})
    if fi_ssh_via_us:
        candidates.append({**FI_SSH, 'failoverTier': 3})
    child = {k: copy.deepcopy(source[k]) for k in ('dns', 'policy') if k in source}
    child['log'] = {'loglevel': 'warning'}
    child.update({'inbounds': inbounds, 'outbounds': ordered, 'routing': {'rules': rules}})
    files = {'transports.json': child, 'vps-candidates.json': {'candidates': candidates}}
    if stage_routing:
        relay = copy.deepcopy(source)
        tags = {i.get('tag') for i in relay.get('inbounds', [])}
        for c, port in PORTS.items():
            outbound = {'tag': f'to-{c}-geo-auto', 'protocol': 'socks', 'settings': {'servers': [{'address': '127.0.0.1', 'port': port}]}}
            if outbound['tag'] in by_tag:
                if by_tag[outbound['tag']] != outbound:
                    raise ValueError('conflicting geo-auto outbound')
            else:
                relay['outbounds'].append(outbound)
        for section in ('observatory', 'burstObservatory'):
            observatory = relay.get(section)
            if not isinstance(observatory, dict) or 'subjectSelector' not in observatory:
                continue
            selectors = observatory['subjectSelector']
            if not isinstance(selectors, list) or not all(isinstance(s, str) for s in selectors):
                raise ValueError('invalid observatory selectors')
            # Xray selectors are prefixes: expand broad selectors to safe source tags.
            excluded = ['to-us-proxy5-auto'] + [f'to-{c}-geo-auto' for c in PORTS]
            safe = [tag for tag in by_tag if not auto_tag(tag)]
            result = []
            for selector in selectors:
                if any(tag.startswith(selector) for tag in excluded):
                    matches = [tag for tag in safe if tag.startswith(selector)]
                    if any(any(ex.startswith(tag) for ex in excluded) for tag in matches):
                        raise ValueError('observatory selector cannot exclude auto outbounds')
                    result.extend(matches)
                else:
                    result.append(selector)
            observatory['subjectSelector'] = list(dict.fromkeys(result))
        new_rules = []
        for rule in relay['routing']['rules']:
            target = rule.get('outboundTag', '')
            balancer = rule.get('balancerTag', '')
            region = country(target) or (balancer[:-5] if balancer in ('de-auto', 'us-auto', 'fi-auto') else None)
            inbound_tags = rule.get('inboundTag')
            network = rule.get('network', 'tcp,udp')
            if target == 'to-us-proxy5-auto' and isinstance(inbound_tags, list) and inbound_tags and all(t in tags for t in inbound_tags) and 'tcp' in network.split(','):
                tcp_rule = copy.deepcopy(rule)
                tcp_rule['network'] = 'tcp'
                tcp_rule['outboundTag'] = 'to-us-geo-auto'
                if not new_rules or new_rules[-1] != tcp_rule:
                    new_rules.append(tcp_rule)
                if 'udp' in network.split(','):
                    udp_rule = copy.deepcopy(rule)
                    udp_rule['network'] = 'udp'
                    new_rules.append(udp_rule)
                continue
            if region and not auto_tag(target) and isinstance(inbound_tags, list) and inbound_tags and all(t in tags for t in inbound_tags) and 'tcp' in network.split(','):
                tcp_rule = copy.deepcopy(rule)
                tcp_rule.pop('balancerTag', None)
                tcp_rule['network'] = 'tcp'
                tcp_rule['outboundTag'] = f'to-{region}-geo-auto'
                if not new_rules or new_rules[-1] != tcp_rule:
                    new_rules.append(tcp_rule)
            new_rules.append(rule)
        relay['routing']['rules'] = new_rules
        files['relay.json'] = relay
    return files


def source_bytes(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600:
            raise ValueError('source must be a regular 0600 file')
        if os.path.abspath(path) == SOURCE and info.st_uid != 0:
            raise ValueError('live source must be root-owned')
        return stream.read()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', default=SOURCE)
    parser.add_argument('--output-dir', required=True)
    parser.add_argument('--stage-routing', action='store_true')
    parser.add_argument('--expected-source-sha256')
    parser.add_argument('--fi-ssh-via-us', action='store_true', help='include existing loopback FI SSH SOCKS TCP transport')
    args = parser.parse_args()
    if args.stage_routing and not re.fullmatch(r'[0-9a-fA-F]{64}', args.expected_source_sha256 or ''):
        parser.error('--stage-routing requires --expected-source-sha256')
    try:
        if args.stage_routing and digest(source_bytes(args.source)) != args.expected_source_sha256.lower():
            raise ValueError('source SHA256 mismatch before read')
        raw = source_bytes(args.source)
        sha = digest(raw)
        if args.stage_routing and sha != args.expected_source_sha256.lower():
            raise ValueError('source SHA256 mismatch during read')
        files = render(json.loads(raw), args.stage_routing, args.fi_ssh_via_us)
        output = Path(args.output_dir)
        if output.resolve().is_relative_to(Path('/etc/vpn-panel')):
            raise ValueError('output directory must not be a live VPN configuration directory')
        output.mkdir(mode=0o700, parents=True, exist_ok=True)
        if output.is_symlink() or stat.S_IMODE(output.stat().st_mode) & 0o077:
            raise ValueError('output directory must be private')
        names = list(files) + ['manifest.json']
        if any((output / n).exists() or (output / n).is_symlink() for n in names):
            raise ValueError('output artifact already exists')
        with tempfile.TemporaryDirectory(prefix='.autoheal-', dir=output) as temp:
            temp = Path(temp)
            hashes = {}
            for name, value in files.items():
                data = (json.dumps(value, indent=2, ensure_ascii=False) + '\n').encode()
                path = temp / name
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, 'wb') as stream:
                    stream.write(data)
                hashes[name] = digest(data)
            for name in ('transports.json', 'relay.json'):
                if name in files:
                    env = os.environ.copy()
                    env.setdefault('XRAY_LOCATION_ASSET', '/etc/vpn-panel/xray-geo')
                    result = subprocess.run([XRAY, 'run', '-test', '-config', str(temp / name)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False, env=env)
                    if result.returncode:
                        raise ValueError(f'Xray validation failed for {name}')
            if args.stage_routing and digest(source_bytes(args.source)) != sha:
                raise ValueError('source SHA256 mismatch at completion')
            manifest = {'source_sha256': sha, 'files_sha256': hashes}
            if args.fi_ssh_via_us:
                manifest['existing_socks'] = [FI_SSH.copy()]
            fd = os.open(temp / 'manifest.json', os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, 'w') as stream:
                json.dump(manifest, stream, indent=2)
                stream.write('\n')
            published = []
            try:
                for name in names:
                    if name == 'manifest.json' and args.stage_routing and digest(source_bytes(args.source)) != sha:
                        raise ValueError('source SHA256 mismatch at completion')
                    os.link(temp / name, output / name, follow_symlinks=False)
                    published.append(output / name)
            except (OSError, ValueError):
                for path in published:
                    path.unlink(missing_ok=True)
                raise
        print('Staged and validated: ' + ', '.join(names))
    except (ValueError, KeyError, TypeError, OSError) as exc:
        if type(exc) is ValueError:
            print('autoheal render failed: ' + str(exc), file=sys.stderr)
        else:
            print('autoheal render failed: invalid source or filesystem error', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
