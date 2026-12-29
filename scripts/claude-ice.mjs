// Live ICE-lite checks only. Never nominate a pair or export the session key.
import {createHmac, randomBytes, timingSafeEqual} from 'node:crypto';
import {crc32} from 'node:zlib';
import {createSocket} from 'node:dgram';
import {connect, createServer} from 'node:net';
import {chmodSync, readFileSync, rmSync} from 'node:fs';
import {once} from 'node:events';

const word = n => Buffer.from([n >>> 8, n & 255]);
const attr = (type, bytes) => Buffer.concat([word(type), word(bytes.length), bytes, Buffer.alloc((-bytes.length) & 3)]);
const mac = (key, bytes) => createHmac('sha1', key).update(bytes).digest();

export function binding(username, key) {
  const fields = Buffer.concat([attr(6, Buffer.from(username)), attr(0x24, Buffer.from([0x6e,0,0,1])), attr(0x802a, randomBytes(8))]);
  const body = Buffer.concat([word(1), word(fields.length + 24), Buffer.from('2112a442','hex'), randomBytes(12), fields]);
  const signed = Buffer.concat([body, attr(8, mac(key, body))]);
  signed.writeUInt16BE(fields.length + 32, 2);
  const fingerprint = Buffer.alloc(4);
  fingerprint.writeUInt32BE((crc32(signed) ^ 0x5354554e) >>> 0);
  return Buffer.concat([signed, attr(0x8028, fingerprint)]);
}

export function verified(data, request, key) {
  if (data.length < 44 || data.readUInt16BE() !== 0x101 || data.readUInt16BE(2) !== data.length - 20 ||
      !data.subarray(4,20).equals(request.subarray(4,20))) return false;
  for (let i = 20; i + 4 <= data.length;) {
    const n = data.readUInt16BE(i+2);
    if (data.readUInt16BE(i) === 8) {
      if (n !== 20 || i + 24 > data.length) return false;
      const prefix = Buffer.from(data.subarray(0,i));
      prefix.writeUInt16BE(i + 4, 2);
      return timingSafeEqual(data.subarray(i+4,i+24), mac(key, prefix));
    }
    i += 4 + ((n + 3) & ~3);
  }
  return false;
}

// Xray accepts SOCKS UDP datagrams directly on its UDP-enabled loopback port.
export async function check(port, ip, session, tcp) {
  const address = Buffer.concat([Buffer.from([1,...ip.split('.').map(Number)]), word(tcp ? 443 : 3478)]);
  const packet = binding(session.username, session.key);
  const socket = tcp ? connect(port,'127.0.0.1') : createSocket('udp4');
  const close = () => tcp ? socket.destroy() : socket.close();
  let closed = false;
  const timer = setTimeout(() => { closed = true; close(); }, 1400);
  try {
    if (!tcp) {
      const header = Buffer.concat([Buffer.alloc(3),address]);
      socket.connect(port,'127.0.0.1');
      await once(socket,'connect');
      return await new Promise((resolve, reject) => {
        socket.on('error',reject).on('close',() => resolve(false));
        socket.on('message', data => {
          if (data.subarray(0,10).equals(header) && verified(data.subarray(10),packet,session.key)) resolve(true);
        });
        const send = () => socket.send(Buffer.concat([header,packet]));
        send();
        const retry = setTimeout(send, 450);
        socket.once('close',() => clearTimeout(retry));
      });
    }
    const chunks = socket[Symbol.asyncIterator]();
    let pending = Buffer.alloc(0);
    const read = async n => {
      while (pending.length < n) {
        const part = await chunks.next();
        if (part.done) throw Error();
        pending = Buffer.concat([pending,part.value]);
      }
      const result = pending.subarray(0,n);
      pending = pending.subarray(n);
      return result;
    };
    socket.write(Buffer.from([5,1,0]));
    if (!(await read(2)).equals(Buffer.from([5,0]))) return null;
    socket.write(Buffer.concat([Buffer.from([5,1,0]),address]));
    const reply = await read(4);
    if (reply[1] !== 0 || ![1,4].includes(reply[3])) return false;
    await read(reply[3] === 1 ? 6 : 18);
    socket.write(Buffer.concat([word(packet.length),packet]));
    const length = (await read(2)).readUInt16BE();
    return length <= 2048 && verified(await read(length),packet,session.key);
  } catch { return tcp ? false : null; }
  finally { clearTimeout(timer); if (!closed) close(); }
}

export function serve(root, current) {
  const path = `${root}/voice.sock`;
  rmSync(path,{force:true});
  const server = createServer(socket => {
    socket.on('error',() => socket.destroy()).setTimeout(3000,() => socket.destroy());
    socket.once('data', async data => {
      try {
        const session = current();
        if (!session || Date.now() > session.until) throw Error();
        const {ips, ports} = JSON.parse(data);
        const config = JSON.parse(readFileSync(`${root}/config.json`,'utf8'));
        const rule = config.routing.rules.find(r => r.ruleTag === 'bez-voice-udp');
        if (!Array.isArray(ports) || ports.length > 5 || !ips.length || ips.length > 8 ||
            JSON.stringify(ips) !== JSON.stringify(session.ips) || JSON.stringify(ips) !== JSON.stringify(rule.ip)) throw Error();
        const results = await Promise.all(ports.map(async port => {
          if (!config.inbounds.some(i => i.listen === '127.0.0.1' && i.port === port && i.protocol === 'socks' &&
              i.tag?.startsWith('bez-canary-node-') && i.settings?.udp)) return null;
          const states = await Promise.all(ips.flatMap(ip => [false,true].map(tcp => check(port,ip,session,tcp))));
          return states.includes(true) ? true : states.includes(null) ? null : false;
        }));
        socket.end(current() === session && Date.now() <= session.until ? JSON.stringify(results) : '[]');
      } catch { socket.end('[]'); }
    });
  });
  server.listen(path,() => chmodSync(path,0o600));
  return server;
}
