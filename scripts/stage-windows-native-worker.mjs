#!/usr/bin/env node
// Offline staging only. The two approval digests must come from independently
// admitted release/build evidence, never from the input directory itself.
import { createHash } from 'node:crypto';
import { lstat, mkdir, open, readFile, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';

const pins = JSON.parse(await readFile(new URL('./desktop/dependencies.json', import.meta.url))).windows;
const platforms = { 'windows-x64': 0x8664, 'windows-arm64': 0xaa64 };
const sha = (bytes) => createHash('sha256').update(bytes).digest('hex');
const digest = (value) => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const spec = (bytes) => ({ bytes: bytes.length, sha256: sha(bytes) });

async function readInput(path, max) {
  const stat = await lstat(path);
  if (!stat.isFile() || stat.size === 0 || stat.size > max) throw Error(`Invalid staging input: ${path}`);
  const file = await open(path, 'r');
  try {
    const actual = await file.stat();
    if (!actual.isFile() || actual.size !== stat.size || actual.ino !== stat.ino || actual.dev !== stat.dev) {
      throw Error(`Staging input changed: ${path}`);
    }
    const bytes = Buffer.alloc(stat.size);
    for (let offset = 0; offset < bytes.length;) {
      const { bytesRead } = await file.read(bytes, offset, bytes.length - offset, offset);
      if (!bytesRead) throw Error(`Truncated staging input: ${path}`);
      offset += bytesRead;
    }
    if ((await file.stat()).size !== bytes.length) throw Error(`Staging input changed: ${path}`);
    return bytes;
  } finally { await file.close(); }
}

function sameArtifact(bytes, expected) {
  return expected?.bytes === bytes.length && expected?.sha256 === sha(bytes);
}

function peMatches(bytes, machine) {
  if (bytes.length < 70 || bytes.toString('ascii', 0, 2) !== 'MZ') return false;
  const offset = bytes.readUInt32LE(60);
  return offset >= 64 && offset + 6 <= bytes.length
    && bytes.readUInt32LE(offset) === 0x4550 && bytes.readUInt16LE(offset + 4) === machine;
}

export async function stageWindowsNativeWorker(platform, input, output, runtimePin, enginePin) {
  if (!Object.hasOwn(platforms, platform) || !digest(runtimePin) || !digest(enginePin)) {
    throw Error('Expected Windows architecture and independent SHA-256 pins for both input manifests');
  }
  const [runtimeBytes, engineBytes] = await Promise.all(['runtime-manifest.json', 'engine-manifest.json']
    .map((name) => readInput(join(input, name), 16384)));
  if (sha(runtimeBytes) !== runtimePin || sha(engineBytes) !== enginePin) {
    throw Error('Windows worker manifest provenance mismatch');
  }
  const runtime = JSON.parse(runtimeBytes);
  const engine = JSON.parse(engineBytes);
  const pin = pins[platform.slice(8)].xray;
  if (runtime.schema !== 'bez.runtime.v1' || engine.schema !== 'bez.desktop.engines.v1'
      || runtime.platform !== platform || engine.platform !== platform
      || typeof runtime.sourceCommit !== 'string' || !/^[a-f0-9]{40}$/.test(runtime.sourceCommit)
      || typeof runtime.version !== 'string' || !/^\d{1,10}\.\d{1,10}\.\d{1,10}$/.test(runtime.version)
      || pin.sha256 !== engine.xrayArchive?.sha256 || pin.url !== engine.xrayArchive?.url) {
    throw Error('Windows worker manifest identity or Xray archive pin mismatch');
  }
  const files = [['bezvpn-dns.exe', runtime.artifacts?.['bez-native-dns']], ['xray.exe', engine.artifacts?.['xray.exe']]];
  const binaries = await Promise.all(files.map(async ([name, expected]) => {
    const bytes = await readInput(join(input, name), 128 * 1024 * 1024);
    if (!sameArtifact(bytes, expected) || !peMatches(bytes, platforms[platform])) {
      throw Error(`Windows worker artifact identity/architecture mismatch: ${name}`);
    }
    return [name, bytes];
  }));
  const artifacts = Object.fromEntries(binaries.map(([name, bytes]) => [name, spec(bytes)]));
  const manifest = {
    schema: 'bez.windows.native-worker.stage.v1',
    installable: false,
    version: runtime.version,
    identity: {
      platform, sourceCommit: runtime.sourceCommit, runtimeManifestSha256: runtimePin,
      workerSha256: artifacts['bezvpn-dns.exe'].sha256, xraySha256: artifacts['xray.exe'].sha256,
    },
    engineManifestSha256: enginePin,
    xrayArchive: pin,
    artifacts,
  };
  // Claim a fresh directory only after all inputs pass. A directory without
  // its last-written manifest is not a stage; no previous output is touched.
  await mkdir(output);
  for (const [name, bytes] of binaries) await writeFile(join(output, name), bytes, { flag: 'wx' });
  await writeFile(join(output, 'manifest.json'), JSON.stringify(manifest, null, 2) + '\n', { flag: 'wx' });
  return manifest;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const args = process.argv.slice(2);
  if (args.length !== 5) throw Error('Usage: stage-windows-native-worker <windows-x64|windows-arm64> INPUT NEW_OUTPUT RUNTIME_MANIFEST_SHA256 ENGINE_MANIFEST_SHA256');
  await stageWindowsNativeWorker(...args);
}
