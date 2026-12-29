import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';

test('npm forwards panel and probe arguments to installed programs', () => {
  const { scripts } = JSON.parse(readFileSync('package.json', 'utf8'));
  assert.match(scripts.start, /BEZ_PANEL_BIN/);
  const cwd = mkdtempSync(join(tmpdir(), 'panel-argv-'));
  try {
    writeFileSync(join(cwd, 'package.json'), JSON.stringify({ scripts }));
    const run = (name: string, ...args: string[]) => execFileSync('npm', ['run', '--silent', name, '--', ...args], {
      cwd, encoding: 'utf8', env: { PATH: process.env.PATH, HOME: cwd, BEZ_PANEL_BIN: '/bin/echo',
        BEZ_PROBE_BIN: '/usr/bin/printf', BEZ_PANEL_ASSET_DIR: 'assets', PORT: '12345', VPN_PANEL_PUBLIC_BASE_URL: 'https://fixture.invalid' },
    }).trim();
    assert.equal(run('start'), 'assets 12345 https://fixture.invalid');
    for (const alias of ['probe:restricted-services', 'probe:restricted-services:compiled']) {
      assert.equal(run(alias, '%s:%s', '--no-probe', '--no-external'), '--no-probe:--no-external');
    }
    const plan = 'vpn-testing/test-plan.json';
    assert.equal(run('render:test-plan'), `render-test-plan ${plan} ${plan}`);
    assert.equal(run('render:test-plan', 'out'), `render-test-plan out ${plan}`);
    assert.equal(run('render:test-plan', 'out', 'template'), 'render-test-plan out template');
  } finally {
    rmSync(cwd, { recursive: true, force: true });
  }
});

test('Rust operational aliases use their installed binaries and forward arguments and failures', () => {
  const { scripts } = JSON.parse(readFileSync('package.json', 'utf8'));
  const aliases = {
    migrate: ['BEZ_DATA_BIN', 'bp-data', 'migrate'],
    'import:xray': ['BEZ_DATA_BIN', 'bp-data', 'import:xray'],
    'import:test-history': ['BEZ_DATA_BIN', 'bp-data', 'import:test-history'],
    'write:xray-relay-config': ['BEZ_RELAYS_BIN', 'bp-relays', 'write:xray-relay-config'],
    'migrate:regional-relays': ['BEZ_RELAYS_BIN', 'bp-relays', 'migrate:regional-relays'],
    'check:subscription': ['BEZ_POLICY_BIN', 'bp-policy', 'check:subscription'],
    'sync:restricted-service-policy': ['BEZ_POLICY_BIN', 'bp-policy', 'sync:restricted-service-policy'],
  } as const;
  for (const [alias, [, binary]] of Object.entries(aliases)) {
    assert.doesNotMatch(scripts[alias], /tsx/);
    assert.ok(scripts[alias].includes(`/usr/local/lib/vpn-panel/${binary}`), alias);
  }
  const cwd = mkdtempSync(join(tmpdir(), 'panel-rust-alias-'));
  try {
    writeFileSync(join(cwd, 'package.json'), JSON.stringify({ scripts }));
    for (const [alias, [override, binary, command]] of Object.entries(aliases)) {
      const run = (bin: string, ...args: string[]) => execFileSync('npm', ['run', '--silent', alias, '--', ...args], {
        cwd, encoding: 'utf8', env: { ...process.env, [override]: bin },
      });
      assert.equal(run('/bin/echo', '--fixture-arg', 'two words').trim(), `${command} --fixture-arg two words`, alias);
      assert.throws(() => run('/bin/false', '--fixture-arg'), { status: 1 }, alias);
    }
  } finally {
    rmSync(cwd, { recursive: true, force: true });
  }
});
