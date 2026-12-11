#!/usr/bin/env python3
"""Project the shared LAN synthesis contract without altering public DNS."""
import argparse
import copy
import ipaddress
import json
import os
from pathlib import Path

CONTRACT = Path(__file__).resolve().parent.parent / 'deploy/lan-dns-policy.json'

def project(config, contract, policy=None):
    edge = str(ipaddress.IPv4Address(contract['edgeIPv4']))
    if contract['version'] != 1:
        raise ValueError('unsupported LAN contract')
    if config.get('udpListen', {}).get('profile') != 'local':
        raise ValueError('standby listener is not local')
    result = copy.deepcopy(config)
    result.setdefault('edgeProfiles', {})['local'] = dict(enabled=True, ipv4=edge, ipv4s=[edge], ttl=60)
    if policy is not None:
        if not isinstance(policy.get('rules'), list) or not policy['rules']:
            raise ValueError('normalized product policy required')
        result['rules'] = copy.deepcopy(policy['rules'])
    return result

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--contract', type=Path, default=CONTRACT)
    parser.add_argument('--edge-ip', action='store_true')
    parser.add_argument('--config', type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--policy', type=Path, help='normalized loadSmartDnsPolicy snapshot')
    args = parser.parse_args()
    contract = json.loads(args.contract.read_text())
    if args.edge_ip:
        print(ipaddress.IPv4Address(contract['edgeIPv4']))
        return
    if args.config is None or args.output is None or args.config.resolve() == args.output.resolve():
        parser.error('distinct input config and output candidate required')
    result = project(json.loads(args.config.read_text()), contract, json.loads(args.policy.read_text()) if args.policy else None)
    # Protected config includes credentials: never print it or use open permissions.
    with open(args.output, 'x', opener=lambda path, flags: os.open(path, flags, 0o600)) as output:
        json.dump(result, output, indent=2)
        output.write('\n')

if __name__ == '__main__':
    main()
