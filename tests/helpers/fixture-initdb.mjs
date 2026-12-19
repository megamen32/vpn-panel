import {spawnSync} from 'node:child_process';
import {statfsSync, statSync} from 'node:fs';
import {join} from 'node:path';

const OUTPUT_LIMIT = 4096;
function tail(value, scratch) {
  if (typeof value !== 'string') return '';
  // Paths in stock initdb output refer to this synthetic fixture only.
  return (scratch ? value.replaceAll(scratch, '<scratch>') : value).slice(-OUTPUT_LIMIT);
}

export function assertFixtureCommand(result, context) {
  if (result.status === 0 && !result.signal && !result.error) return;
  const code = result.error?.code;
  throw new Error('initdb failed: '+JSON.stringify({
    status: result.status ?? null,
    signal: result.signal ?? null,
    errorCode: typeof code === 'string' && /^[A-Z0-9_]{1,40}$/.test(code) ? code : null,
    elapsedMs: context.elapsedMs,
    version: context.version,
    euid: context.euid,
    scratchUid: context.scratchUid,
    scratchMode: context.scratchMode,
    filesystemType: context.filesystemType,
    freeBytes: context.freeBytes,
    stdout: tail(result.stdout, context.scratch),
    stderr: tail(result.stderr, context.scratch),
  }));
}

export function initializeFixtureDatabase(bin, scratch, run = spawnSync) {
  const executable = join(bin, 'initdb');
  const data = join(scratch, 'data');
  // Do not pass runtime settings, account secrets, or arbitrary PG_* values
  // to the fixture initializer or include the environment in the report.
  const options = {encoding:'utf8',timeout:15000,maxBuffer:1024*1024,
    env:{PATH:'/usr/bin:/bin',LC_ALL:'C',TMPDIR:scratch}};
  // This throwaway cluster is deleted after the test; its server already runs
  // with fsync=off. Durability is not part of this fixture's contract.
  const started = performance.now();
  const result = run(executable,
    ['-D',data,'-U','bez_fixture','-A','trust','--no-locale','--encoding=UTF8','--no-sync'], options);
  if (result.status === 0 && !result.signal && !result.error) return data;

  const elapsedMs = Math.round(performance.now()-started);
  const versionResult = run(executable,['--version'],{...options,timeout:2000,maxBuffer:4096});
  const firstLine = versionResult.stdout?.split(/\r?\n/,1)[0] ?? '';
  const context = {scratch,elapsedMs,euid:process.geteuid?.(),
    version:/^initdb \(PostgreSQL\) [ -~]{1,160}$/.test(firstLine) ? firstLine : null};
  // Secondary metadata errors must never replace the original command error.
  try {
    const stat = statSync(scratch);
    context.scratchUid = stat.uid;
    context.scratchMode = (stat.mode & 0o777).toString(8);
  } catch {}
  try {
    const fs = statfsSync(scratch);
    context.filesystemType = fs.type;
    context.freeBytes = fs.bavail * fs.bsize;
  } catch {}
  assertFixtureCommand(result, context);
  return data;
}
