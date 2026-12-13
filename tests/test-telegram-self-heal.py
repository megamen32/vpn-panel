import os
import pathlib
import subprocess
import tempfile
import unittest

SCRIPT = pathlib.Path(__file__).resolve().parents[1] / 'scripts/telegram-lane-self-heal.sh'


class RecoveryTest(unittest.TestCase):
    def setUp(self):
        root = SCRIPT.parent.parent / '.tmp'
        root.mkdir(exist_ok=True)
        self.tmp = tempfile.TemporaryDirectory(dir=root)
        self.addCleanup(self.tmp.cleanup)
        self.root = pathlib.Path(self.tmp.name)
        self.bin = self.root / 'bin'
        self.bin.mkdir()
        mocks = {
            'timeout': '''#!/bin/bash
shift
if [[ "$1" == bash ]]; then
  [[ "$*" == *2228* ]] && exit "${MANAGEMENT_FAIL:-0}"
  exit "${UPSTREAM_FAIL:-0}"
fi
exec "$@"
''',
            'ssh': '''#!/bin/bash
if [[ "$*" == *"docker update"* ]]; then
 printf '%s\\n' "$*" >> "$TEST_ROOT/budget-updates"
 exit 0
fi
if [[ "$*" == *"ha apps restart"* ]]; then
 echo restart >> "$TEST_ROOT/actions"
 touch "$TEST_ROOT/recovered"
 exit 0
fi
if [[ "$*" == *"docker inspect"* ]]; then
 [[ "${MANAGEMENT_FAIL:-0}" == 1 ]] && exit 255
 [[ -e "$TEST_ROOT/recovered" ]] && exit 0
 [[ "${STACK_FAIL:-0}" == 1 ]] && exit 10
 exit 0
fi
exit 0
''',
            # Only skip the post-restart settling delay; the shared IPC timer
            # must retain its real bounded sleep and owned-child cleanup.
            'sleep': '#!/bin/bash\n[[ "$1" == 25 ]] && exit 0\nexec /bin/sleep "$@"\n',
            'date': '''#!/usr/bin/env python3
import os, pathlib, sys
if sys.argv[1:] != ['+%s']:
 os.execv('/bin/date', ['date', *sys.argv[1:]])
clock = pathlib.Path(os.environ['TEST_ROOT']) / 'clock'
now = int(clock.read_text()) if clock.exists() else 1800000000
clock.write_text(str(now + 10))
print(now)
''',
            'dig': '#!/bin/bash\n[[ "${DNS_FAIL:-0}" == 1 ]] && exit 1\necho HEADER\n',
        }
        for name, text in mocks.items():
            p = self.bin / name
            p.write_text(text)
            p.chmod(0o755)
        protocol = self.root / 'protocol-ok.py'
        protocol.write_text('raise SystemExit(0)\n')
        self.env = dict(os.environ, TELEGRAM_MTPROTO_HELPER=str(protocol),
                        PATH=f'{self.bin}:/usr/bin:/bin', TEST_ROOT=str(self.root),
                        TELEGRAM_LANE_STATE_DIR=str(self.root / 'state'),
                        TELEGRAM_LANE_MAX_DYNAMIC_DCS='0')

    def run_cycle(self, *args, **env):
        return subprocess.run(['bash', str(SCRIPT), *args], env=dict(self.env, **env),
                              capture_output=True, text=True, check=True, timeout=10).stdout

    def actions(self):
        p = self.root / 'actions'
        return p.read_text().splitlines() if p.exists() else []

    def test_healthy_never_restarts(self):
        self.run_cycle()
        self.assertEqual(self.actions(), [])

    def test_reapplies_measured_memory_budget_without_swap(self):
        self.run_cycle()
        updates = (self.root / 'budget-updates').read_text().splitlines()
        self.assertEqual(len(updates), 1)
        self.assertIn('--memory 1280m --memory-swap 1280m', updates[0])
        self.assertIn('--cpus 2 --pids-limit 128 --blkio-weight 100', updates[0])

    def test_upstream_outage_does_not_restart_dns(self):
        for _ in range(3):
            self.run_cycle(UPSTREAM_FAIL='1')
        self.assertEqual(self.actions(), [])

    def test_two_local_failures_recover_once(self):
        self.run_cycle(STACK_FAIL='1')
        self.assertEqual(self.actions(), [])
        self.assertIn('restart performed; local=true', self.run_cycle(STACK_FAIL='1'))
        self.assertEqual(self.actions(), ['restart'])
        self.run_cycle(STACK_FAIL='1')
        self.assertEqual(self.actions(), ['restart'])

    def test_cooldown_bounds_persistent_failure(self):
        self.run_cycle(STACK_FAIL='1')
        self.run_cycle(STACK_FAIL='1')
        (self.root / 'recovered').unlink()
        self.assertIn('cooldown', self.run_cycle(STACK_FAIL='1'))
        self.assertEqual(self.actions(), ['restart'])

    def test_unreachable_management_does_not_restart(self):
        self.run_cycle(MANAGEMENT_FAIL='1', STACK_FAIL='1')
        self.assertEqual(self.actions(), [])

    def test_dry_run_never_mutates_service(self):
        # A dry-run consumes but never persists earlier real observations.
        self.run_cycle(STACK_FAIL='1')
        before = (self.root / 'state/planner.json').read_bytes()
        budget_before = (self.root / 'budget-updates').read_bytes()
        self.assertIn('would restart app_00000000', self.run_cycle('--dry-run', STACK_FAIL='1'))
        self.assertEqual(self.actions(), [])
        self.assertEqual((self.root / 'state/planner.json').read_bytes(), before)
        self.assertEqual((self.root / 'budget-updates').read_bytes(), budget_before)

    def test_unresponsive_dns_triggers_bounded_recovery(self):
        self.run_cycle(DNS_FAIL='1')
        self.run_cycle(DNS_FAIL='1')
        self.assertEqual(self.actions(), ['restart'])
        self.assertIn('cooldown', self.run_cycle(DNS_FAIL='1'))


class RouterDiscoveryForkTest(unittest.TestCase):
    """The router-side membership test must not fork per candidate address.

    Incident 2026-11-01: `discover_active_dc_ips()` ran `ipset test
    telegram_v4 "$ip"` once per unique conntrack destination. On the OpenWrt
    router that is 1798 forks per cycle, every minute. On a 116 MiB box the
    kernel ran out of memory and killed haproxy, tcpdump, curl and
    smart-edge-failover; the fleet-health producer saw load1=31.51 while the
    CPU read 11.7%. The router must now only be read, never used as the
    matching engine.
    """

    SCRIPT = pathlib.Path(__file__).resolve().parents[1] / 'scripts/telegram-lane-self-heal.sh'

    def discovery_body(self):
        text = self.SCRIPT.read_text()
        start = text.index('discover_active_dc_ips()')
        end = text.index('\n}', start)
        return text[start:end]

    @staticmethod
    def strip_comments(body):
        """Shell comments must not be read as code by these assertions."""
        lines = []
        for line in body.splitlines():
            stripped = line.strip()
            if stripped.startswith('#'):
                continue
            lines.append(line)
        return '\n'.join(lines)

    def test_no_per_address_ipset_test_on_the_router(self):
        code = self.strip_comments(self.discovery_body())
        self.assertNotIn(
            'ipset test telegram_v4',
            code,
            'the remote pipeline must not run `ipset test` per candidate address',
        )
        self.assertNotIn(
            'while read -r ip',
            code,
            'the remote pipeline must not loop over addresses on the router',
        )

    def test_router_side_is_read_only_and_matching_is_local(self):
        code = self.strip_comments(self.discovery_body())
        # The router only reads the set and the conntrack destinations.
        self.assertIn('ipset list telegram_v4', code)
        self.assertIn('conntrack -L', code)
        # The prefix match runs here, in one awk pass, not on the router.
        self.assertIn('function ip2int', code)
        self.assertIn('@@SET@@', code)
        self.assertIn('@@ADDR@@', code)

    def test_remote_command_forks_a_fixed_small_number_of_processes(self):
        """The remote shell must not scale its fork count with the input size."""
        code = self.strip_comments(self.discovery_body())
        remote = code[code.index('ssh -o BatchMode'):code.rindex("' 2>/dev/null")]
        # Every pipeline stage is a fixed set of commands: no loop over IPs.
        self.assertNotIn('for ', remote)
        self.assertNotIn('while ', remote)
        # Exactly the two plain readers are allowed on the router.
        self.assertEqual(remote.count('ipset list'), 1)
        self.assertEqual(remote.count('conntrack -L'), 1)

    def test_prefix_membership_is_correct_for_the_live_set(self):
        """The awk matcher must reproduce `ipset test` semantics for hash:net."""
        code = self.strip_comments(self.discovery_body())
        start = code.index('awk -v max=')
        program = code[start:]
        program = program[program.index("'") + 1:]
        program = program[:program.rindex("'")]
        program = program.strip()
        script = self.SCRIPT.parent.parent / '.tmp' / 'self-heal-matcher-check.sh'
        script.parent.mkdir(exist_ok=True)
        program_file = script.with_suffix('.awk')
        program_file.write_text(program + '\n')
        script.write_text('#!/bin/bash\nset -euo pipefail\nexec awk -v max=8 -f '
                          + str(program_file).replace("'", "'\\''") + '\n')
        script.chmod(0o755)
        try:
            members = '\n'.join([
                '91.108.4.0/22', '91.108.8.0/22', '91.108.12.0/22', '91.108.16.0/22',
                '91.108.20.0/22', '91.108.56.0/22', '91.105.192.0/23',
                '149.154.160.0/20', '185.76.151.0/24',
            ])
            addresses = '\n'.join([
                '149.154.167.51',      # inside 149.154.160.0/20
                '149.154.167.35',      # inside 149.154.160.0/20
                '149.154.167.99',      # inside 149.154.160.0/20
                '91.108.56.130',       # inside 91.108.56.0/22
                '91.108.4.10',         # inside 91.108.4.0/22
                '8.8.8.8',             # outside every prefix
                '185.76.151.7',        # inside 185.76.151.0/24
                '149.154.175.1',       # inside 149.154.160.0/20 (last address)
                '149.154.176.1',       # outside 149.154.160.0/20
            ])
            payload = '@@SET@@\n' + members + '\n@@ADDR@@\n' + addresses + '\n'
            result = subprocess.run(['bash', str(script)], input=payload, capture_output=True,
                                    text=True, check=True)
            selected = result.stdout.split()
            self.assertIn('149.154.167.51', selected)
            self.assertIn('149.154.167.35', selected)
            self.assertIn('149.154.167.99', selected)
            self.assertIn('91.108.56.130', selected)
            self.assertIn('91.108.4.10', selected)
            self.assertIn('185.76.151.7', selected)
            self.assertIn('149.154.175.1', selected)
            self.assertNotIn('8.8.8.8', selected)
            self.assertNotIn('149.154.176.1', selected)
        finally:
            script.unlink(missing_ok=True)
            program_file.unlink(missing_ok=True)


if __name__ == '__main__':
    unittest.main()
