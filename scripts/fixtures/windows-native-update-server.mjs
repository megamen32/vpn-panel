import https from 'node:https';
import {readFileSync, appendFileSync, writeFileSync} from 'node:fs';
import path from 'node:path';

const config = JSON.parse(readFileSync(process.argv[2], 'utf8'));
const manifestBytes = readFileSync(path.join(config.runtime, 'runtime-manifest.json'));
const manifest = JSON.parse(manifestBytes);
const prefix = `/install/bez/runtime/${manifest.platform}/`;
const files = new Set(['bez', 'bez-tray', 'bez-native-xray', 'bez-native-dns']);
const server = https.createServer({pfx: readFileSync(config.pfx), passphrase: config.password}, (req, res) => {
  const authenticated = req.headers.authorization === `Bearer ${config.token}`;
  const mode = readFileSync(config.mode, 'utf8').trim();
  let status = 404, bytes = Buffer.from('not found');
  if (!authenticated) { status = 401; bytes = Buffer.from('unauthorized'); }
  else if (req.method === 'GET' && req.url === `${prefix}manifest.json`) {
    status = 200; bytes = manifestBytes;
  } else if (req.method === 'GET' && req.url?.startsWith(`${prefix}${manifest.sourceCommit}/`)) {
    const name = req.url.slice(`${prefix}${manifest.sourceCommit}/`.length);
    if (files.has(name)) {
      status = 200; bytes = readFileSync(path.join(config.runtime, `${name}.exe`));
      if (mode === 'corrupt' && name === 'bez-native-dns') { bytes = Buffer.from(bytes); bytes[0] ^= 1; }
    }
  }
  appendFileSync(config.audit, JSON.stringify({path: req.url, status, authenticated, mode, bytes: bytes.length}) + '\n');
  res.writeHead(status, {'Content-Type': 'application/octet-stream', 'Content-Length': bytes.length, 'Cache-Control': 'no-store'});
  res.end(bytes);
});
server.listen(0, '127.0.0.1', () => writeFileSync(config.ready, JSON.stringify({url: `https://127.0.0.1:${server.address().port}`})));
for (const signal of ['SIGINT', 'SIGTERM']) process.on(signal, () => server.close(() => process.exit(0)));
