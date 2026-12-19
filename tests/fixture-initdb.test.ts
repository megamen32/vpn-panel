import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {assertFixtureCommand, initializeFixtureDatabase} from './helpers/fixture-initdb.mjs';

const context = {elapsedMs:17,version:'initdb fixture',euid:1000,scratchMode:'700',scratch:'/tmp/synthetic-dir'};

function failed(result) {
  let message;
  assert.throws(() => assertFixtureCommand(result,context), error => {
    message = error.message;
    return true;
  });
  return JSON.parse(message.slice('initdb failed: '.length));
}

test('stdout-only exit 1 shows the failed stage and bounded scratch/toolchain facts', () => {
  const result=spawnSync(process.execPath,['-e','console.log("bootstrap /tmp/synthetic-dir");process.exit(1)'],{encoding:'utf8'});
  const info=failed(result);
  assert.equal(info.status,1);
  assert.equal(info.signal,null);
  assert.equal(info.stderr,'');
  assert.match(info.stdout,/bootstrap <scratch>/);
  assert.equal(info.elapsedMs,17);
  assert.equal(info.euid,1000);
  assert.equal(info.scratchMode,'700');
  assert.equal(info.version,'initdb fixture');
  assert.ok(!JSON.stringify(info).includes(context.scratch));
});

test('spawn error and signal are reported without process error paths or unbounded output', () => {
  const result=spawnSync('/nonexistent/fixture-initdb-executable',[],{encoding:'utf8'});
  const info=failed(result);
  assert.equal(info.status,null);
  assert.equal(info.errorCode,'ENOENT');
  assert.ok(!JSON.stringify(info).includes('/nonexistent'));
  const signal=failed({status:null,signal:'SIGTERM',stdout:'z'.repeat(10000),stderr:'known failure'});
  assert.equal(signal.signal,'SIGTERM');
  assert.ok(signal.stdout.length <= 4096);
  assert.equal(signal.stderr,'known failure');
});

test('status 0 keeps the successful lifecycle path', () => {
  assert.doesNotThrow(() => assertFixtureCommand({status:0,signal:null},context));
});

test('disposable PostgreSQL fixture skips disk sync without changing the command budget', () => {
  const calls = [];
  const scratch = '/disposable-scratch';
  const initialized = initializeFixtureDatabase('/fixture-pg-bin', scratch, (command, args, options) => {
    calls.push({command, args, timeout: options.timeout});
    return {status: 0, signal: null};
  });
  assert.equal(initialized, scratch + '/data');
  assert.deepEqual(calls, [{
    command: '/fixture-pg-bin/initdb',
    args: ['-D', scratch + '/data', '-U', 'bez_fixture', '-A', 'trust', '--no-locale', '--encoding=UTF8', '--no-sync'],
    timeout: 15000,
  }]);
});
