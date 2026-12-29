import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import test from 'node:test';

test('the panel starts in Rust and tooling installs without Fastify', () => {
  const { scripts } = JSON.parse(readFileSync('package.json', 'utf8'));
  assert.match(scripts.start, /bez-panel-server/);
  assert.doesNotMatch(JSON.stringify(scripts), /(?:src|dist)\/server\.[tj]s/);
  assert.equal(existsSync('src/server.ts'), false);
  assert.doesNotMatch(readFileSync('package-lock.json', 'utf8'), /node_modules\/@?fastify\b/);
});
