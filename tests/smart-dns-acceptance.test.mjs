import test from 'node:test';
import assert from 'node:assert/strict';
import { verifyWindowsSmartDns } from './fixtures/smart-dns-acceptance.mjs';

const dns = (servers4, origin4, servers6) => [
  { guid: 'fixture-gateway', family: 'IPv4', origin: origin4, servers: servers4 },
  { guid: 'fixture-gateway', family: 'IPv6', origin: 'static', servers: servers6 },
];
const baseline = dns(['192.0.2.53'], 'dhcp', ['2001:db8::53', '2001:db8::54']);
const routes = [
  { prefix: '0.0.0.0/0', interface: 'fixture-gateway', nextHop: '192.0.2.1', metric: 10 },
  { prefix: '::/0', interface: 'fixture-gateway', nextHop: 'fe80::1', metric: 10 },
];
const receipt = {
  before: { dns: baseline, routes },
  active: {
    dns: dns(['127.0.0.1'], 'static', ['::1']),
    routes: [...routes, { prefix: '203.0.113.1/32', interface: 'Bez Smart DNS' },
      { prefix: '198.18.0.0/15', interface: 'Bez Smart DNS' }],
    selectedAnswers: ['203.0.113.1'],
    selectedHttps: true,
    directHttps: true,
  },
  after: { dns: structuredClone(baseline), routes: structuredClone(routes) },
};
test('Windows Smart DNS accepts effective apply and exact restoration; order of rows is immaterial', () => {
  const valid = structuredClone(receipt);
  valid.after.dns.reverse();
  valid.after.routes.reverse();
  assert.deepEqual(verifyWindowsSmartDns(valid), []);
});
test('Windows Smart DNS rejects default and split routes on the TUN for both address families', () => {
  for (const prefix of ['0.0.0.0/0', '::/0', '128.0.0.0/1', '8000::/1', '0.0.0.0/2']) {
    const invalid = structuredClone(receipt);
    invalid.active.routes.push({ prefix, interface: 'Bez Smart DNS' });
    assert.ok(verifyWindowsSmartDns(invalid).includes('active.tun_route_scope'), prefix);
  }
});
test('Windows Smart DNS rejects a lost baseline route or missing synthetic route', () => {
  for (const [index, error] of [[0, 'active.default_routes'], [2, 'active.tun_routes_missing']]) {
    const invalid = structuredClone(receipt);
    invalid.active.routes.splice(index, 1);
    assert.ok(verifyWindowsSmartDns(invalid).includes(error), error);
  }
});
test('successful setup is not enough: effective selected DNS and both HTTPS probes are mandatory', () => {
  for (const [key, value] of [['selectedAnswers', ['192.0.2.22']], ['selectedHttps', false], ['directHttps', undefined]]) {
    const invalid = structuredClone(receipt);
    invalid.active[key] = value;
    assert.ok(verifyWindowsSmartDns(invalid).includes('active.' + key), key);
  }
});
test('static resolver order, DHCP origin, and absence of owned routes must restore independently', () => {
  const invalid = structuredClone(receipt);
  invalid.after.dns[0].origin = 'static';
  invalid.after.dns[1].servers.reverse();
  invalid.after.routes.push({ prefix: '203.0.113.1/32', interface: 'Bez Smart DNS' });
  assert.deepEqual(verifyWindowsSmartDns(invalid), ['after.dns', 'after.tun_routes']);
});
test('a missing snapshot or incomplete baseline fails closed', () => {
  assert.deepEqual(verifyWindowsSmartDns({}), ['snapshot.missing']);
  const invalid = structuredClone(receipt);
  invalid.before.dns = [];
  assert.ok(verifyWindowsSmartDns(invalid).includes('before.dns'));
});
