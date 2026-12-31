import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdir, mkdtemp, readdir, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { stageWindowsNativeWorker } from '../scripts/stage-windows-native-worker.mjs';
import { verifyWindowsNativeSmartDns } from './fixtures/windows-native-smart-dns-acceptance.mjs';

const pins = JSON.parse(await readFile(new URL('../scripts/desktop/dependencies.json', import.meta.url), 'utf8')).windows;
const sha = (bytes: Uint8Array) => createHash('sha256').update(bytes).digest('hex');
const spec = (bytes: Uint8Array) => ({ bytes: bytes.length, sha256: sha(bytes) });

function pe(arch: 'x64' | 'arm64', marker: number) {
  const bytes = Buffer.alloc(80, marker);
  bytes.write('MZ');
  bytes.writeUInt32LE(64, 60);
  bytes.writeUInt32LE(0x4550, 64);
  bytes.writeUInt16LE(arch === 'x64' ? 0x8664 : 0xaa64, 68);
  return bytes;
}

test('Windows native stage keeps only independently pinned Rust/Xray inputs, for both architectures', async (t) => {
  const root = await mkdtemp(join(tmpdir(), 'bez-win-stage-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  for (const arch of ['x64', 'arm64'] as const) {
    const platform = `windows-${arch}`;
    const other = arch === 'x64' ? 'arm64' : 'x64';
    const worker = pe(arch, 4), xray = pe(arch, 9);
    const runtime = { schema: 'bez.runtime.v1', platform, sourceCommit: 'a'.repeat(40),
      version: '1.2.3', artifacts: { 'bez-native-dns': spec(worker) } };
    const engine = { schema: 'bez.desktop.engines.v1', platform,
      xrayArchive: pins[arch].xray, artifacts: { 'xray.exe': spec(xray) } };
    const input = join(root, arch);
    await mkdir(input);
    const write = async (name: string, value: Buffer) => {
      await writeFile(join(input, name), value);
      return sha(value);
    };
    const runtimePin = await write('runtime-manifest.json', Buffer.from(JSON.stringify(runtime)));
    const enginePin = await write('engine-manifest.json', Buffer.from(JSON.stringify(engine)));
    await write('bezvpn-dns.exe', worker);
    await write('xray.exe', xray);
    await write('sing-box.exe', Buffer.from('not a candidate input'));
    await write('policy.py', Buffer.from('not a candidate input'));
    const output = join(root, platform);
    await assert.rejects(stageWindowsNativeWorker(platform, input, output, 'b'.repeat(64), enginePin), /provenance/);
    await assert.rejects(stageWindowsNativeWorker(`windows-${other}`, input, output, runtimePin, enginePin), /identity/);
    await write('xray.exe', pe(other, 9));
    await assert.rejects(stageWindowsNativeWorker(platform, input, output, runtimePin, enginePin), /artifact identity/);
    const wrongPe = await write('engine-manifest.json', Buffer.from(JSON.stringify({
      ...engine, artifacts: { 'xray.exe': spec(pe(other, 9)) },
    })));
    await assert.rejects(stageWindowsNativeWorker(platform, input, output, runtimePin, wrongPe), /architecture/);
    const wrongPin = await write('engine-manifest.json', Buffer.from(JSON.stringify({ ...engine, xrayArchive: pins[other].xray })));
    await assert.rejects(stageWindowsNativeWorker(platform, input, output, runtimePin, wrongPin), /archive pin/);
    await write('engine-manifest.json', Buffer.from(JSON.stringify(engine)));
    await write('xray.exe', xray);
    const stage = await stageWindowsNativeWorker(platform, input, output, runtimePin, enginePin);
    assert.deepEqual((await readdir(output)).sort(), ['bezvpn-dns.exe', 'manifest.json', 'xray.exe']);
    assert.equal(stage.installable, false);
    assert.equal(stage.identity.platform, platform);
    assert.equal(stage.identity.runtimeManifestSha256, runtimePin);
    assert.equal(stage.identity.sourceCommit, runtime.sourceCommit);
    assert.equal(stage.engineManifestSha256, enginePin);
    assert.deepEqual(stage.artifacts['xray.exe'], spec(xray));
    await assert.rejects(stageWindowsNativeWorker(platform, input, output, runtimePin, enginePin), { code: 'EEXIST' });
    assert.deepEqual(JSON.parse(await readFile(join(output, 'manifest.json'), 'utf8')), stage);
  }
});

const dns = [
  { guid: 'gateway', interfaceIndex: 6, inScope: true, family: 'IPv4', origin: 'dhcp', servers: ['192.0.2.53'] },
  { guid: 'gateway', interfaceIndex: 6, inScope: true, family: 'IPv6', origin: 'static', servers: ['2001:db8::53', '2001:db8::54'] },
  { guid: 'unowned', interfaceIndex: 7, inScope: false, family: 'IPv4', origin: 'static', servers: ['10.0.0.53'] },
  { guid: 'unowned', interfaceIndex: 7, inScope: false, family: 'IPv6', origin: 'dhcp', servers: [] },
];
const route = (prefix: string, nextHop: string, name = 'gateway', interfaceIndex = 6) =>
  ({ prefix, interface: name, interfaceIndex, nextHop, metric: 10 });
const routes = [
  route('0.0.0.0/0', '192.0.2.1'),
  route('::/0', 'fe80::1'),
  route('10.0.0.0/24', '0.0.0.0', 'unowned', 7),
];
const tun = (prefix: string, nextHop = '0.0.0.0') => route(prefix, nextHop, 'BezVPN Smart DNS', 8);
const baseline = { dns, routes, proxyFingerprint: 'a'.repeat(64) };
const receipt = {
  before: structuredClone(baseline),
  active: {
    dns: dns.map((row) => row.inScope ? { ...row, origin: 'static', servers: [row.family === 'IPv4' ? '127.0.0.1' : '::1'] } : row),
    routes: [...routes, tun('203.0.113.1/32'), tun('198.18.0.0/15')],
    selectedA: ['203.0.113.1'], selectedAAAA: [] as string[], selectedHttpsRecords: [] as string[],
    selectedHttps: true, directHttps: true, proxyFingerprint: 'b'.repeat(64),
  },
  after: structuredClone(baseline),
};

test('Windows Smart DNS receipt proves scoped dual-stack DNS and exact restoration', () => {
  const valid = structuredClone(receipt);
  valid.after.dns.reverse();
  valid.after.routes.reverse();
  assert.deepEqual(verifyWindowsNativeSmartDns(valid), []);
  const failed = structuredClone(receipt);
  failed.active.dns[1].servers = ['2001:db8::53'];
  failed.active.dns[2].servers = ['127.0.0.1'];
  failed.after.dns[0].origin = 'static';
  failed.after.dns[1].servers.reverse();
  failed.after.proxyFingerprint = failed.active.proxyFingerprint;
  assert.deepEqual(verifyWindowsNativeSmartDns(failed), ['active.scoped_dns', 'after.dns', 'after.proxy']);
});

test('Windows Smart DNS cannot install any extra default/split routes, or lose existing routes', () => {
  for (const prefix of ['0.0.0.0/0', '::/0', '128.0.0.0/1', '8000::/1', '2001:db8::1/128']) {
    const failed = structuredClone(receipt);
    failed.active.routes.push(tun(prefix, prefix.includes(':') ? '::' : '0.0.0.0'));
    assert.ok(verifyWindowsNativeSmartDns(failed).includes('active.tun_route_scope'), prefix);
  }
  for (const index of [0, 1]) {
    const failed = structuredClone(receipt);
    failed.active.routes[index].metric += 1;
    assert.ok(verifyWindowsNativeSmartDns(failed).includes('active.default_routes'));
  }
  const failed = structuredClone(receipt);
  failed.active.routes.pop();
  failed.after.routes.push(tun('203.0.113.1/32'));
  assert.deepEqual(verifyWindowsNativeSmartDns(failed), ['active.tun_routes_missing', 'after.routes']);
});

test('Windows Smart DNS acceptance needs selected DNS and both HTTPS probes, not just setup', () => {
  const failed = structuredClone(receipt);
  failed.active.selectedAAAA.push('2001:db8::51');
  failed.active.selectedHttpsRecords.push('h3');
  failed.active.selectedHttps = false;
  failed.active.directHttps = false;
  assert.deepEqual(verifyWindowsNativeSmartDns(failed), ['active.selected_dns', 'active.selected_https', 'active.direct_https']);
  assert.deepEqual(verifyWindowsNativeSmartDns({}), ['snapshot.missing-or-invalid']);
});
