import { ownsSmartDnsTunSideRoute } from './windows-smart-dns-tun-routes.mjs';
const knownTun = 'bez smart dns';
const synthetic = ['203.0.113.1/32', '198.18.0.0/15'];
const isTun = ({ interface: name }) => name.toLowerCase() === knownTun;
const isDefault = ({ prefix }) => prefix === '0.0.0.0/0' || prefix === '::/0';
const ordered = (rows, key) => rows.map(key).map((value) => JSON.stringify(value)).sort();
const equal = (left, right) => JSON.stringify(left) === JSON.stringify(right);

const dnsKey = ({ guid, family, origin, servers }) => [guid.toLowerCase(), family, origin, servers];
const endpointKey = ({ guid, family }) => [guid.toLowerCase(), family];
const routeKey = ({ prefix, interface: name, nextHop, metric }) => [prefix, name.toLowerCase(), nextHop, metric];
const defaultRoutes = (snapshot) => ordered(snapshot.routes.filter(isDefault), routeKey);
const validDns = (row) => row && typeof row.guid === 'string' && row.guid.length > 0
  && ['IPv4', 'IPv6'].includes(row.family) && ['dhcp', 'static'].includes(row.origin)
  && Array.isArray(row.servers) && row.servers.every((value) => typeof value === 'string');
const validRoute = (row) => row && typeof row.prefix === 'string' && row.prefix.includes('/')
  && typeof row.interface === 'string' && row.interface.length > 0;
const valid = (snapshot) => snapshot && Array.isArray(snapshot.dns) && snapshot.dns.every(validDns)
  && Array.isArray(snapshot.routes) && snapshot.routes.every(validRoute);

export function verifyWindowsSmartDns(receipt) {
  const { before, active, after } = receipt ?? {};
  if (![before, active, after].every(valid)) return ['snapshot.missing'];
  const keys = ordered(before.dns, endpointKey);
  const tunRoutes = active.routes.filter(isTun);
  const previousDefaults = defaultRoutes(before);
  const expectedLoopback = { IPv4: '127.0.0.1', IPv6: '::1' };
  const expectedReports = [
    ['before.dns', keys.length > 0 && new Set(keys).size === keys.length
      && before.dns.some(({ family, servers }) => family === 'IPv4' && servers.length > 0)
      && before.dns.every(({ servers }) => servers.every((server) => !['127.0.0.1', '::1'].includes(server)))],
    ['before.routes', previousDefaults.length > 0 && !before.routes.some(isTun)],
    ['active.dns', equal(ordered(active.dns, endpointKey), keys)
      && active.dns.every(({ family, servers, origin }) =>
        origin === 'static' && equal(servers, [expectedLoopback[family]]))],
    ['active.default_routes', equal(defaultRoutes(active), previousDefaults)],
    ['active.tun_route_scope', tunRoutes.every(({ prefix }) => synthetic.includes(prefix)
      || ownsSmartDnsTunSideRoute(prefix)
      || ['224.0.0.0/4', '255.255.255.255/32',
          'fe80::/64', 'ff00::/8'].includes(prefix)
      || /^fe80:[0-9a-f:]+\/128$/i.test(prefix))],
    ['active.tun_routes_missing', synthetic.every((prefix) => tunRoutes.some((row) => row.prefix === prefix))],
    ['active.selectedAnswers', equal(active.selectedAnswers, ['203.0.113.1'])],
    ['active.selectedHttps', active.selectedHttps === true],
    ['active.directHttps', active.directHttps === true],
    ['after.dns', equal(ordered(after.dns, dnsKey), ordered(before.dns, dnsKey))],
    ['after.default_routes', equal(defaultRoutes(after), previousDefaults)],
    ['after.tun_routes', !after.routes.some(isTun)],
  ];
  return expectedReports.filter(([, passed]) => !passed).map(([name]) => name);
}
