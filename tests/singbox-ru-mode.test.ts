import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { singBoxSubscription } from '../src/subscriptions.js';
import { ruGeoDir } from '../src/ru-geo.js';
import type { SecureConfig } from '../src/secure-config.js';
import type { Endpoint } from '../src/types.js';

const secure = { defaults: { domain_strategy: 'AsIs' }, nodes: [], server_configs: {} } as unknown as SecureConfig;
const endpoint: Endpoint = {
  id: 'de-hysteria2', label: 'DE Hysteria2', kind: 'hysteria2', address: 'vpn2.example.com',
  port: 24443, profile_id: 'de-hysteria2', enabled: true, sort_order: 1,
  config: { public_catalog: true, sni: 'vpn2.example.com' },
};
const bundle = {
  accountId: 'a', clientId: 'c', login: 'test', displayName: 'test', token: 'fixture',
  xrayUuid: '11111111-1111-4111-8111-111111111111', endpoints: [endpoint],
};

const BASE_URL = 'https://vpn.example.com';

type Route = {
  rule_set?: Array<Record<string, unknown>>;
  rules: Array<Record<string, unknown>>;
  final?: string;
};

const routeOf = (config: Record<string, unknown>): Route => config.route as Route;

test('the all-mode sing-box subscription tunnels everything and declares no rule set', () => {
  const config = singBoxSubscription(bundle, secure, { mode: 'all' });
  const route = routeOf(config);

  // A remote rule set is downloaded during route init with FastFail, so a
  // subscription that declares one needs a reachable download host. The
  // all-mode profile stays self-contained: nothing to fetch, nothing to fail.
  assert.equal(route.rule_set, undefined);
  assert.equal(route.final, 'proxy');
  assert.deepEqual(route.rules, [{ ip_is_private: true, outbound: 'direct' }]);
});

test('the default sing-box subscription is the RU mode', () => {
  // The product promise is that Russian traffic stays on the direct line and
  // everything else goes through the tunnel. The default of the sing-box
  // format used to be the opposite of the Clash and Xray formats, so a
  // client that switched the format of its subscription silently changed
  // the routing policy.
  assert.throws(
    () => singBoxSubscription(bundle, secure),
    /public base URL/,
    'the default mode needs the address of the panel, like the Clash format',
  );
  const config = singBoxSubscription(bundle, secure, { publicBaseUrl: BASE_URL });
  const ruleSets = routeOf(config).rule_set ?? [];
  assert.equal(ruleSets.length, 2, 'the default profile carries the Russian exception');
});

test('the RU sing-box subscription declares the two remote rule sets', () => {
  const config = singBoxSubscription(bundle, secure, { mode: 'ru', publicBaseUrl: BASE_URL });
  const route = routeOf(config);
  const ruleSets = route.rule_set ?? [];

  assert.equal(ruleSets.length, 2);
  for (const entry of ruleSets) {
    // The source format is plain JSON, so the client reads the file without
    // the sing-box compiler that produces the binary .srs form, and the panel
    // can serve it straight from its own public URL.
    assert.equal(entry.type, 'remote');
    assert.equal(entry.format, 'source');
    // The rule set is fetched before the tunnel carries anything, so the
    // download must not depend on the tunnel it configures.
    assert.equal(entry.download_detour, 'direct');
    assert.ok(entry.update_interval, 'a remote rule set must refresh itself');
  }

  const domains = ruleSets.find((entry) => entry.tag === 'geosite-ru');
  const addresses = ruleSets.find((entry) => entry.tag === 'geoip-ru');
  assert.ok(domains, 'the Russian domain rule set must be declared');
  assert.ok(addresses, 'the Russian address rule set must be declared');
  assert.ok(String(domains.url).startsWith(BASE_URL));
  assert.ok(String(domains.url).endsWith('/geo/singbox-ru-domains.json'));
  assert.ok(String(addresses.url).startsWith(BASE_URL));
  assert.ok(String(addresses.url).endsWith('/geo/singbox-ru-ips.json'));
});

test('the RU sing-box subscription keeps Russian traffic direct and tunnels everything else', () => {
  const config = singBoxSubscription(bundle, secure, { mode: 'ru', publicBaseUrl: BASE_URL });
  const route = routeOf(config);

  assert.deepEqual(route.rules[0], { ip_is_private: true, outbound: 'direct' });
  const domains = route.rules.find((rule) => rule.rule_set === 'geosite-ru');
  const addresses = route.rules.find((rule) => rule.rule_set === 'geoip-ru');
  assert.equal(domains?.outbound, 'direct');
  assert.equal(addresses?.outbound, 'direct');
  assert.equal(route.final, 'proxy');
});

test('the RU sing-box subscription refuses to build without the public base URL', () => {
  // Without the panel address there is nowhere to fetch the rule sets from,
  // and a rule set that cannot be downloaded stops the client from routing
  // at all, so this has to fail loudly instead of shipping a broken profile.
  assert.throws(() => singBoxSubscription(bundle, secure, { mode: 'ru' }), /public base URL/);
});

const geoDir = ruGeoDir();
const ruleSetFiles = ['singbox-ru-domains.json', 'singbox-ru-ips.json'];
const ruleSetsBuilt = ruleSetFiles.every((name) => existsSync(join(geoDir, name)));

test('the built sing-box rule sets are valid source rule sets', { skip: ruleSetsBuilt ? false : 'the RU rule sets are not built on this machine' }, () => {
  for (const name of ruleSetFiles) {
    const parsed = JSON.parse(readFileSync(join(geoDir, name), 'utf8')) as { version?: unknown; rules?: unknown };
    assert.equal(parsed.version, 3, `${name} must be a version 3 source rule set`);
    assert.ok(Array.isArray(parsed.rules) && parsed.rules.length > 0, `${name} must carry rules`);
  }
});
