// MAIN world: reduce signaling before crossing into extension code.
(() => {
  if (location.origin !== 'https://claude.ai') return;
  const parse = text => {
    if (typeof text !== 'string' || text.length > 262144) return;
    try { return JSON.parse(text); } catch { return; }
  };
  const fragment = sdp => sdp.match(/^a=ice-ufrag:(\S+)/m)?.[1];
  const report = voice => window.dispatchEvent(new CustomEvent('bez-voice', {detail:JSON.stringify(voice)}));
  let current;
  window.WebSocket = new Proxy(WebSocket, {
    construct(target, args, ctor) {
      const ws = Reflect.construct(target, args, ctor);
      if (new URL(ws.url).origin !== 'wss://claude.ai') return ws;
      let local;
      const send = ws.send;
      ws.send = function(data) {
        const frame = parse(data);
        if (frame?.type === 'media_offer' && typeof frame.data?.sdp === 'string') local = fragment(frame.data.sdp);
        return send.call(this, data);
      };
      ws.addEventListener('close', () => { if (current === ws) { current = undefined; report(null); } });
      ws.addEventListener('message', event => {
        if (!event.isTrusted) return;
        const frame = parse(event.data);
        const sdp = frame?.data?.sdp;
        if (frame?.type !== 'media_answer' || typeof sdp !== 'string') return;
        const udp = new Set(), tcp = new Set();
        for (const line of sdp.split(/\r?\n/)) {
          const m = /^a=candidate:\S+ 1 (udp|tcp) \d+ ([\d.]+) (\d+) typ host(?: (.*))?$/i.exec(line);
          if (!m) continue;
          if (m[1].toLowerCase() === 'udp' && m[3] === '3478') udp.add(m[2]);
          if (m[1].toLowerCase() === 'tcp' && m[3] === '443' && /(?:^| )tcptype passive(?: |$)/.test(m[4])) tcp.add(m[2]);
        }
        const ips = [...udp].filter(ip => tcp.has(ip)).sort();
        if (!ips.length || ips.length > 8) return;
        const remote = fragment(sdp), key = sdp.match(/^a=ice-pwd:(\S+)/m)?.[1];
        current = ws;
        report(local && remote && key && /^a=ice-lite\s*$/m.test(sdp) ? {ips, username:`${remote}:${local}`, key} : {ips});
      });
      return ws;
    },
  });
})();
