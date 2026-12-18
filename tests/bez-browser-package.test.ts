import assert from 'node:assert/strict';
import { test } from 'node:test';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, rmSync, symlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';

const packager = fileURLToPath(new URL('../scripts/package-browser-recovery.py', import.meta.url));
const identity = JSON.parse(readFileSync(new URL('../browser/bez-recovery/identity.json', import.meta.url), 'utf8'));

function fixture() {
  const root = mkdtempSync(join(tmpdir(), 'bez-browser-package-'));
  const source = join(root, 'extension');
  mkdirSync(source);
  const manifest = {
    manifest_version: 3, name: 'Bez recovery fixture', version: '0.1.0',
    key: identity.public_key,
    permissions: ['nativeMessaging', 'webRequest', 'storage', 'tabs', 'webNavigation', 'proxy'],
    host_permissions: ['https://*/*'],
    background: { service_worker: 'worker.mjs', type: 'module' },
    action: { default_popup: 'popup.html' }
  };
  writeFileSync(join(source, 'identity.json'), JSON.stringify(identity));
  writeFileSync(join(source, 'manifest.json'), JSON.stringify(manifest));
  writeFileSync(join(source, 'worker.mjs'), 'export const ready = true;\n');
  writeFileSync(join(source, 'popup.html'), '<!doctype html><title>Bez</title>\n');
  return { root, source, manifest };
}

function pack(source: string, output: string) {
  return spawnSync('python3', [packager, '--source', source, '--output', output],
    { encoding: 'utf8', timeout: 15000 });
}

test('browser package preserves the native identity and is byte reproducible', () => {
  const f = fixture();
  try {
    const first = pack(f.source, join(f.root, 'one.zip'));
    assert.equal(first.status, 0, first.stderr);
    const receipt = JSON.parse(first.stdout);
    assert.equal(receipt.extension_id, identity.extension_id);
    assert.equal(receipt.files, 4);
    const second = pack(f.source, join(f.root, 'two.zip'));
    assert.equal(second.status, 0, second.stderr);
    assert.deepEqual(readFileSync(join(f.root, 'one.zip')), readFileSync(join(f.root, 'two.zip')));
    const inspected = spawnSync('python3', ['-c',
      'import zipfile,json,sys; z=zipfile.ZipFile(sys.argv[1]); print(json.dumps({"files":z.namelist(),"manifest":json.loads(z.read("manifest.json"))}))',
      join(f.root, 'one.zip')], { encoding: 'utf8' });
    assert.equal(inspected.status, 0, inspected.stderr);
    const artifact = JSON.parse(inspected.stdout);
    assert.deepEqual(artifact.files, ['identity.json', 'manifest.json', 'popup.html', 'worker.mjs']);
    assert.equal(artifact.manifest.key, identity.public_key);
  } finally { rmSync(f.root, { recursive: true, force: true }); }
});

test('browser package rejects a changed extension identity or unexpected sensitive permission', () => {
  const f = fixture();
  try {
    writeFileSync(join(f.source, 'identity.json'), JSON.stringify({ ...identity, extension_id: 'a'.repeat(32) }));
    let result = pack(f.source, join(f.root, 'bad-id.zip'));
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /identity/i);
    writeFileSync(join(f.source, 'identity.json'), JSON.stringify(identity));
    writeFileSync(join(f.source, 'manifest.json'), JSON.stringify({
      ...f.manifest, permissions: [...f.manifest.permissions, 'cookies']
    }));
    result = pack(f.source, join(f.root, 'bad-permission.zip'));
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /permission/i);
  } finally { rmSync(f.root, { recursive: true, force: true }); }
});

test('browser package rejects absent entry points and symlinked external contents', () => {
  const f = fixture();
  try {
    rmSync(join(f.source, 'worker.mjs'));
    let result = pack(f.source, join(f.root, 'missing.zip'));
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /entry|worker/i);
    writeFileSync(join(f.root, 'outside.mjs'), 'private fixture\n');
    symlinkSync(join(f.root, 'outside.mjs'), join(f.source, 'worker.mjs'));
    result = pack(f.source, join(f.root, 'symlink.zip'));
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /symbolic|symlink/i);
  } finally { rmSync(f.root, { recursive: true, force: true }); }
});
