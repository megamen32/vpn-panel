import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { test } from 'node:test';

test('shared planner image context uses one Git commit and preserves foreign files', () => {
  const result = spawnSync('python3', ['tests/fixtures/shared-planner-context.py'], {
    cwd: process.cwd(), encoding: 'utf8', timeout: 30_000,
  });
  assert.equal(result.status, 0, `${result.stdout}\n${result.stderr}`);
});
