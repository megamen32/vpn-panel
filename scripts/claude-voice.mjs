// Local diagnostic adapter. Never log frames, URLs, browser identifiers or SDP.
import {readFileSync, writeFileSync, renameSync, rmSync, utimesSync} from 'node:fs';
import {execFileSync} from 'node:child_process';
import {homedir} from 'node:os';
import {isIPv4} from 'node:net';
import {pathToFileURL} from 'node:url';
import {serve} from './claude-ice.mjs';

const root = process.env.BEZ_DESKTOP_STATE_DIR || `${homedir()}/Library/Application Support/BezVPN`;

export function candidates(url, frame) {
  try {
    if (new URL(url).origin !== 'wss://claude.ai') return [];
    const answer = JSON.parse(frame);
    if (answer.type !== 'media_answer') return [];
    const udp = new Set(), tcp = new Set();
    for (const line of answer.data.sdp.split(/\r?\n/)) {
      const m = /^a=candidate:\S+ 1 (udp|tcp) \d+ ([\d.]+) (\d+) typ host(?: (.*))?$/i.exec(line);
      if (!m || !isIPv4(m[2])) continue;
      if (m[1].toLowerCase() === 'udp' && m[3] === '3478') udp.add(m[2]);
      if (m[1].toLowerCase() === 'tcp' && m[3] === '443' && /(?:^| )tcptype passive(?: |$)/.test(m[4])) tcp.add(m[2]);
    }
    return [...udp].filter(ip => tcp.has(ip)).sort();
  } catch { return []; }
}

function apply(ips) {
  const path = `${root}/claude-voice.json`;
  const tmp = `${path}.${process.pid}`;
  let previous;
  try { previous = readFileSync(path, 'utf8'); } catch (e) { if (e.code !== 'ENOENT') throw e; }
  if (previous === JSON.stringify(ips)) return;
  const save = text => {
    writeFileSync(tmp, text, {mode:0o600, flag:'wx'});
    renameSync(tmp, path);
  };
  save(JSON.stringify(ips));
  try { execFileSync('bez', ['routes-refresh'], {stdio:'ignore'}); }
  catch (e) {
    if (previous === undefined) rmSync(path); else save(previous);
    throw e;
  }
  console.log('Updated Claude Voice routes. Retry the call if signaling restarted.');
}

async function watch(port) {
  if (!/^\d{1,5}$/.test(port)) throw Error();
  const origin = `127.0.0.1:${port}`;
  const pages = await (await fetch(`http://${origin}/json/list`, {redirect:'error'})).json();
  const page = pages.find(p => p.type === 'page' && p.url.startsWith('https://claude.ai/'));
  if (!page?.webSocketDebuggerUrl.startsWith(`ws://${origin}/devtools/page/`)) throw Error();
  const socket = new WebSocket(page.webSocketDebuggerUrl);
  const ids = new Set();
  const offers = new Map();
  let session;
  let server;
  socket.onclose = () => { session = undefined; server?.close(); };
  socket.onopen = () => socket.send(JSON.stringify({id:1, method:'Network.enable'}));
  socket.onerror = () => { process.exitCode = 1; };
  socket.onmessage = event => {
    const {method, params:p} = JSON.parse(event.data);
    if (method === 'Network.webSocketCreated' && p.url.startsWith('wss://claude.ai/')) ids.add(p.requestId);
    if (method === 'Network.webSocketClosed') {
      ids.delete(p.requestId); offers.delete(p.requestId);
      if (session?.id === p.requestId) session = undefined;
    }
    if (!['Network.webSocketFrameReceived','Network.webSocketFrameSent'].includes(method) || !ids.has(p.requestId)) return;
    let frame;
    try { frame = JSON.parse(p.response.payloadData); } catch { return; }
    const sdp = frame?.data?.sdp;
    if (typeof sdp !== 'string') return;
    const ufrag = sdp.match(/^a=ice-ufrag:(\S+)/m)?.[1];
    if (method === 'Network.webSocketFrameSent') {
      if (frame.type === 'media_offer') offers.set(p.requestId, ufrag);
      return;
    }
    const ips = candidates('wss://claude.ai/', p.response.payloadData);
    if (ips.length) {
      const local = offers.get(p.requestId);
      const key = sdp.match(/^a=ice-pwd:(\S+)/m)?.[1];
      session = undefined;
      if (key && local && ufrag && /^a=ice-lite\s*$/m.test(sdp)) {
        session = {id:p.requestId, ips, key, username:`${ufrag}:${local}`, until:Date.now()+60000};
        const until = session.until;
        setTimeout(() => { if (session?.until === until) session = undefined; },60000).unref();
      }
      try {
        apply(ips);
        if (session) {
          if (server) utimesSync(`${root}/voice.sock`, new Date(), new Date());
          else server = serve(root, () => session);
        }
      } catch { console.error('Claude Voice route refresh failed.'); }
    }
  };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    if (process.argv[2] === '--watch') await watch(process.argv[3]);
    else if (process.argv[2] === '--clear') apply([]);
    else {
      const entries = JSON.parse(readFileSync(0, 'utf8')).log.entries;
      const answers = entries.flatMap(e => (e._webSocketMessages ?? [])
        .filter(m => m.type === 'receive').map(m => [m.time, candidates(e.request.url, m.data)]))
        .filter(([,ips]) => ips.length).sort(([a],[b]) => a-b);
      if (!answers.length) throw Error();
      const ips = answers.at(-1)[1];
      if (process.argv[2] === '--apply') apply(ips); else console.log(JSON.stringify(ips));
    }
  } catch { console.error('No usable Claude answer, browser connection or route refresh.'); process.exitCode = 1; }
}
