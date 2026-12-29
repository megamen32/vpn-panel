import test from 'node:test';
import assert from 'node:assert/strict';
import { candidates } from './claude-voice.mjs';
import { binding, verified, check } from './claude-ice.mjs';
import { createSocket } from 'node:dgram';
import { createServer } from 'node:net';
import { once } from 'node:events';
import { createHmac } from 'node:crypto';

function success(request) {
  const reply = Buffer.from(request.subarray(0,20));
  reply.writeUInt16BE(0x101); reply.writeUInt16BE(24,2);
  return Buffer.concat([reply, Buffer.from([0,8,0,20]),createHmac('sha1','fixture').update(reply).digest()]);
}

test('loopback SOCKS datagrams and framed TCP require a media reply', async t => {
  const session = {username:'remote:local', key:'fixture'};
  const udp = createSocket('udp4');
  udp.bind(0,'127.0.0.1');
  await once(udp,'listening');
  t.after(() => udp.close());
  udp.on('message',(data,from) => {
    assert.equal(data.readUInt16BE(8),3478);
    udp.send(Buffer.concat([data.subarray(0,10),success(data.subarray(10))]),from.port,from.address);
  });
  const tcp = createServer(socket => socket.once('data',() => {
    socket.write(Buffer.from([5,0]));
    socket.once('data',request => {
      assert.equal(request.readUInt16BE(8),443);
      socket.write(Buffer.from([5,0,0,1,0,0,0,0,0,0]));
      socket.once('data',frame => socket.end(Buffer.concat([Buffer.from([0,44]),success(frame.subarray(2))])));
    });
  }));
  tcp.listen(0,'127.0.0.1');
  await once(tcp,'listening');
  t.after(() => tcp.close());
  for (const server of [tcp,udp]) {
    const probe = key => check(server.address().port,'8.8.4.4',{...session,key},server === tcp);
    assert.equal(await probe('fixture'),true);
    assert.equal(await probe('wrong'),false);
  }
});

test('only a signed ICE success for the current transaction proves media transport', () => {
  const request = binding('remote:local', 'fixture');
  const packet = success(request);
  assert.ok(verified(packet, request, 'fixture'));
  assert.ok(!verified(packet, request, 'wrong'));
  assert.ok(!verified(packet, binding('remote:local','fixture'), 'fixture'));
  assert.ok(!verified(request, request, 'fixture'));
});

test('only paired remote Claude ICE host candidates survive rotation', () => {
  const answer = ip => JSON.stringify({type:'media_answer', data:{sdp:
    `a=candidate:1 1 udp 10 ${ip} 3478 typ host\r\na=candidate:2 1 tcp 9 ${ip} 443 typ host tcptype passive\r\n`}});
  const url = 'wss://claude.ai/voice';
  for (const ip of ['8.8.4.4','1.1.1.1']) {
    assert.deepEqual(candidates(url, answer(ip)), [ip]);
    assert.deepEqual(candidates('wss://claude.ai.example.org/', answer(ip)), []);
    for (const text of [answer(ip).replace('3478','53'), answer(ip).replace('passive','active'),
      answer(ip).replace('media_answer','media_offer'), answer(ip).replace(ip,'9.9.9.9')]) {
      assert.deepEqual(candidates(url,text), []);
    }
  }
});
