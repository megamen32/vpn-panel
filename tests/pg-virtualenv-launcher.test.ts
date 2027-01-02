import assert from 'node:assert/strict';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, copyFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, dirname, join, relative } from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { test } from 'node:test';

const repo = fileURLToPath(new URL('../', import.meta.url));
const cases = ['deploy_postgres.sh', 'runtime_matrix.sh'] as const;
const paths = 'rust/bez-panel-server/tests';
const helper = join(paths, 'pg_virtualenv_launcher.sh');

function put(root: string, file: string, text: string, mode = 0o644) {
  const full = join(root, file);
  mkdirSync(dirname(full), { recursive: true });
  writeFileSync(full, text, { mode });
}

function copy(root: string, file: string) {
  mkdirSync(dirname(join(root, file)), { recursive: true });
  copyFileSync(join(repo, file), join(root, file));
}

function quoted(value: string) {
  return "'" + value.replaceAll("'", "'\\''") + "'";
}

type Mode = 'installed' | 'explicit' | 'hosted' | 'missing' | 'invalid';

function runFixture(caller: typeof cases[number], mode: Mode) {
  const root = mkdtempSync(join(tmpdir(), 'pg-launcher-contract-'));
  const home = join(root, 'owner home');
  const bin = join(root, 'bin');
  const scratch = join(root, 'scratch');
  const receipt = join(root, 'receipt');
  const explicit = join(home, 'custom launcher');
  const installed = join(home, '.local/bin/pg_virtualenv');
  const hosted = join(bin, 'pg_virtualenv');
  const selected = mode === 'explicit' ? explicit : mode === 'hosted' ? hosted : installed;
  try {
    mkdirSync(home, { recursive: true });
    mkdirSync(scratch, { recursive: true });
    mkdirSync(bin, { recursive: true });
    copy(root, join(paths, caller));
    if (existsSync(join(repo, helper))) copy(root, helper);
    put(root, 'scripts/deploy-all.sh', '');
    put(root, 'deploy/server-88/telegram-transparent-lane.json', '{}');
    put(root, 'rust/bez-panel-server/src/xray_generate/parity.json', JSON.stringify(
      [...Array(6).fill(null), { secure: { defaults: {}, server_configs: {} } }],
    ));
    put(root, join(paths, 'one_http.py'), '');
    put(root, join(paths, 'router-desync-http.sh'), '#!/bin/sh\nexit 0\n');
    const binary = 'rust/bez-panel-server/target/debug/bez-panel-server';
    put(root, binary, '', 0o755);
    put(root, 'bin/cargo', '#!/bin/sh\nexit 0\n', 0o755);
    // Intercept the caller's env -i boundary: never run the system pg_virtualenv
    // even on the pre-fix scripts. A wrong executable fails before dispatch.
    put(root, 'bin/env', [
      '#!/bin/bash',
      'set -eu',
      '[[ "$1" == -i ]] || exit 98',
      'shift',
      'for arg in "$@"; do',
      '  [[ "$arg" == *=* ]] && continue',
      '  if [[ "$arg" != "$FAKE_EXPECTED_LAUNCHER" ]]; then',
      '    echo "unguarded launcher: $arg" >&2; exit 97',
      '  fi',
      '  exec /usr/bin/env -i "$@"',
      'done',
      'exit 98',
      '',
    ].join('\n'), 0o755);
    if (mode !== 'missing' && mode !== 'invalid') {
      put(root, relative(root, selected), [
        '#!/bin/bash',
        'set -eu',
        'printf "%s\\0" "$HOME" "$PATH" "$@" > ' + quoted(receipt),
        '',
      ].join('\n'), 0o755);
    }
    const result = spawnSync('/bin/bash', [join(root, paths, caller), join(root, binary)], {
      cwd: root,
      timeout: 15_000,
      encoding: 'utf8',
      env: {
        PATH: bin + ':/usr/bin:/bin',
        HOME: home,
        TMPDIR: scratch,
        FAKE_EXPECTED_LAUNCHER: selected,
        ...(mode === 'explicit' ? { BEZ_PG_VIRTUALENV_LAUNCHER: explicit } : {}),
        ...(mode === 'invalid' ? { BEZ_PG_VIRTUALENV_LAUNCHER: explicit } : {}),
        ...(mode === 'hosted' ? { GITHUB_ACTIONS: 'true', RUNNER_ENVIRONMENT: 'github-hosted' } : {}),
      },
    });
    if (result.error) throw result.error;
    if (mode === 'missing' || mode === 'invalid') {
      assert.notEqual(result.status, 0);
      assert.match(result.stderr, /pg_virtualenv launcher/);
      assert.equal(existsSync(receipt), false);
      return;
    }
    assert.equal(result.status, 0, result.stderr);
    const [childHome, childPath, ...args] = readFileSync(receipt, 'utf8').split('\0').slice(0, -1);
    assert.ok(!childPath.split(':').includes(bin), 'the caller environment must stay scrubbed');
    assert.ok(!childPath.split(':').includes(join(home, '.local/bin')), 'do not restore the outer PATH');
    if (caller === 'deploy_postgres.sh') {
      assert.notEqual(childHome, home, 'deployment fixture must keep its temporary HOME');
      assert.ok(childHome.startsWith(scratch + '/'));
      assert.equal(childPath, '/usr/bin:/bin');
      assert.deepEqual(args, ['-t', 'bash', '-eu']);
    } else {
      assert.equal(childHome, home);
      assert.ok(childPath.endsWith(':/usr/bin:/bin'));
      assert.deepEqual(args.slice(0, 4), ['-v', '18', 'python3', '-B']);
      assert.equal(basename(args[4]), 'one_http.py');
    }
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

for (const caller of cases) {
  for (const mode of ['installed', 'explicit', 'hosted', 'missing', 'invalid'] as const) {
    test(caller + ' selects a ' + mode + ' PostgreSQL launcher without unsanitizing env', {
      skip: process.platform !== 'linux',
    }, () => runFixture(caller, mode));
  }
}
