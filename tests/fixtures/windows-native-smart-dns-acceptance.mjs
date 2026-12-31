import { ownsSmartDnsTunSideRoute } from './windows-smart-dns-tun-routes.mjs';
import { isIP } from 'node:net';

const tunName = 'bezvpn smart dns';
const synthetic = ['203.0.113.1/32', '198.18.0.0/15'];
const isTun = ({ interface: name }) => name.toLowerCase() === tunName;
const isDefault = ({ prefix }) => prefix === '0.0.0.0/0' || prefix === '::/0';
const ordered = (rows, key) => rows.map(key).map((value) => JSON.stringify(value)).sort();
const equal = (left, right) => JSON.stringify(left) === JSON.stringify(right);

const endpoint = ({ guid, family }) => [guid.toLowerCase(), family];
const dnsKey = (row) => [...endpoint(row), row.interfaceIndex, row.inScope, row.origin, row.servers];
const routeKey = ({ prefix, interface: name, interfaceIndex, nextHop, metric }) =>
  [prefix, name.toLowerCase(), interfaceIndex, nextHop, metric];
const validIndex = (n) => Number.isSafeInteger(n) && n > 0;
const validDns = (row) => row && typeof row.guid === 'string' && row.guid.length > 0
  && validIndex(row.interfaceIndex) && typeof row.inScope === 'boolean'
  && ['IPv4', 'IPv6'].includes(row.family) && ['dhcp', 'static'].includes(row.origin)
  && Array.isArray(row.servers) && row.servers.every((value) =>
    typeof value === 'string' && isIP(value) === (row.family === 'IPv4' ? 4 : 6));
const validPrefix = (prefix) => {
  if (typeof prefix !== 'string') return false;
  const [addr, bits, ...extra] = prefix.split('/');
  const family = isIP(addr);
  return extra.length === 0 && !!family && /^\d{1,3}$/.test(bits) && Number(bits) <= (family === 4 ? 32 : 128);
};
const validRoute = (row) => row && validPrefix(row.prefix)
  && typeof row.interface === 'string' && row.interface.length > 0 && validIndex(row.interfaceIndex)
  && typeof row.nextHop === 'string' && isIP(row.nextHop) === isIP(row.prefix.split('/')[0])
  && Number.isSafeInteger(row.metric) && row.metric >= 0;
const valid = (snapshot) => snapshot && Array.isArray(snapshot.dns) && snapshot.dns.every(validDns)
  && Array.isArray(snapshot.routes) && snapshot.routes.every(validRoute)
  && typeof snapshot.proxyFingerprint === 'string' && /^[a-f0-9]{64}$/.test(snapshot.proxyFingerprint);
const noAnswers = (answers) => Array.isArray(answers) && answers.length === 0;
const allowedTunRoute = ({ prefix }) => synthetic.includes(prefix) || ownsSmartDnsTunSideRoute(prefix) || [
  '224.0.0.0/4', '255.255.255.255/32', 'fe80::/64', 'ff00::/8',
].includes(prefix) || /^fe80:[a-f0-9:]*\/128$/i.test(prefix);

export function verifyWindowsNativeSmartDns(receipt) {
  const { before, active, after } = receipt ?? {};
  if (![before, active, after].every(valid)) return ['snapshot.missing-or-invalid'];
  const defaults = ordered(before.routes.filter(isDefault), routeKey);
  const scope = before.dns.filter((row) => row.inScope);
  const defaultIndices = new Set(before.routes.filter(isDefault).map((row) => row.interfaceIndex));
  const keys = ordered(before.dns, endpoint);
  const tun = active.routes.filter(isTun);
  // Interfaces newly created by the candidate must not alias an existing one.
  const baselineIndices = new Set([...before.routes, ...before.dns].map((row) => row.interfaceIndex));
  const tunIndex = tun[0]?.interfaceIndex;
  const expectedLoopback = { IPv4: '127.0.0.1', IPv6: '::1' };
  const expectedDns = before.dns.map((row) => row.inScope
    ? { ...row, origin: 'static', servers: [expectedLoopback[row.family]] }
    : row);
  const reports = [
    ['before.scope', new Set(keys).size === keys.length && scope.length > 0
      && scope.every((row) => defaultIndices.has(row.interfaceIndex) && scope.some((peer) =>
        peer.guid.toLowerCase() === row.guid.toLowerCase() && peer.interfaceIndex === row.interfaceIndex
        && peer.family !== row.family))
      && ['IPv4', 'IPv6'].every((family) => scope.some((row) => row.family === family && row.servers.length > 0))
      && scope.every(({ servers }) => servers.every((server) => !['127.0.0.1', '::1'].includes(server)))],
    ['before.defaults', ['0.0.0.0/0', '::/0'].every((prefix) => before.routes.some((row) => row.prefix === prefix))
      && !before.routes.some(isTun)],
    ['active.scoped_dns', equal(ordered(active.dns, dnsKey), ordered(expectedDns, dnsKey))],
    ['active.default_routes', equal(ordered(active.routes.filter(isDefault), routeKey), defaults)],
    ['active.unowned_routes', equal(ordered(active.routes.filter((row) => !isTun(row)), routeKey), ordered(before.routes, routeKey))],
    ['active.tun_route_scope', !baselineIndices.has(tunIndex) && tun.every((row) => row.interfaceIndex === tunIndex && allowedTunRoute(row))],
    ['active.tun_routes_missing', synthetic.every((prefix) => tun.filter((row) => row.prefix === prefix).length === 1)],
    ['active.selected_dns', equal(active.selectedA, ['203.0.113.1']) && noAnswers(active.selectedAAAA) && noAnswers(active.selectedHttpsRecords)],
    ['active.selected_https', active.selectedHttps === true],
    ['active.direct_https', active.directHttps === true],
    ['after.dns', equal(ordered(after.dns, dnsKey), ordered(before.dns, dnsKey))],
    ['after.routes', equal(ordered(after.routes, routeKey), ordered(before.routes, routeKey))],
    ['after.proxy', after.proxyFingerprint === before.proxyFingerprint],
  ];
  return reports.filter(([, passed]) => !passed).map(([name]) => name);
}
