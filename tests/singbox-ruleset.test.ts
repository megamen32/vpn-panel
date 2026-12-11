import test from 'node:test';
import assert from 'node:assert/strict';
import { singBoxSubscription } from '../src/subscriptions.js';
import type { SecureConfig } from '../src/secure-config.js';
import type { Endpoint } from '../src/types.js';

const secure = { defaults: { domain_strategy: 'AsIs' }, nodes: [], server_configs: {} } as unknown as SecureConfig;
const endpoint: Endpoint = {
  id: 'de-hysteria2', label: 'DE Hysteria2', kind: 'hysteria2', address: 'vpn2.example.com',
  port: 24443, profile_id: 'de-hysteria2', enabled: true, sort_order: 1,
  config: { public_catalog: true, sni: 'vpn2.example.com' },
};
// A WS-over-TLS endpoint builds without any Reality key material, so the
// fixture exercises a TCP transport the generator can actually emit.
const tcpEndpoint: Endpoint = {
  id: 'de-cdn', label: 'DE CDN', kind: 'vless-ws', address: 'cdn.example.net', port: 443,
  profile_id: 'de-cdn', enabled: true, sort_order: 2,
  config: {
    public_catalog: true,
    query: { type: 'ws', sni: 'vpn2.example.com', host: 'vpn2.example.com', path: '/cdn-ws', fp: 'chrome' },
  },
};
const bundle = {
  accountId: 'a', clientId: 'c', login: 'test', displayName: 'test', token: 'fixture',
  xrayUuid: '11111111-1111-4111-8111-111111111111', endpoints: [endpoint, tcpEndpoint],
};

/** Every HTTP URL in the generated config, including optional health probes. */
const fetchableUrls = (config: Record<string, unknown>): string[] => {
  const found: string[] = [];
  const walk = (node: unknown): void => {
    if (typeof node === "string") {
      if (/^https?:\/\//.test(node)) found.push(node);
      return;
    }
    if (Array.isArray(node)) return node.forEach(walk);
    if (node && typeof node === "object") Object.values(node).forEach(walk);
  };
  walk(config);
  return found;
};

test('the sing-box subscription needs nothing fetched from the internet to start', () => {
  const config = singBoxSubscription(bundle, secure, { mode: 'all' });

  // sing-box downloads a declared remote rule set during route init with
  // FastFail, so a network that cannot reach the host fails to initialise
  // routing entirely. That surfaces as a tunnel that is up and carrying
  // nothing, and it was caused here by a rule set that 404s upstream.
  const route = config.route as { rule_set?: unknown[] };
  assert.deepEqual(route.rule_set ?? [], [], "the config must declare no remote rule set");

  const outbounds = config.outbounds as Array<Record<string, unknown>>;
  const auto = outbounds.find((outbound) => outbound.tag === 'auto');
  assert.equal(auto?.type, 'urltest');
  assert.equal(auto?.url, 'https://www.gstatic.com/generate_204');
  const urls = fetchableUrls(config);
  assert.deepEqual(urls.filter((url) => url !== auto?.url && !url.startsWith('https://1.1.1.1/')), [],
    'the config must not declare unexpected remote downloads');
});

test('every rule set referenced anywhere in the config is declared', () => {
  const config = singBoxSubscription(bundle, secure, { mode: 'all' });
  const route = config.route as { rule_set?: Array<{ tag?: string }> };
  const declared = (route.rule_set ?? []).map((entry) => entry.tag);
  const dns = config.dns as { rules?: Array<{ rule_set?: string[] }> };
  for (const rule of dns.rules ?? []) {
    for (const tag of rule.rule_set ?? []) {
      assert.ok(declared.includes(tag), `DNS rule references undeclared rule set: ${tag}`);
    }
  }
});

test('the DNS rule uses a field sing-box defines for DNS rules', () => {
  const config = singBoxSubscription(bundle, secure, { mode: 'all' });
  const rules = (config.dns as { rules?: Array<Record<string, unknown>> }).rules ?? [];
  // ip_accept_private is not a DNS-rule field; sing-box's strict decoder
  // rejects the whole config on it, which is the difference between a working
  // subscription and one no client can load.
  assert.equal(rules.length, 2);
  assert.equal(rules[0].ip_is_private, true);
  assert.equal(rules[0].server, "local");
  // The catch-all answers with A records only: a client on a network without
  // native IPv6 cannot dial the AAAA record it would otherwise get, and the
  // request dies instead of falling back to IPv4.
  assert.equal(rules[1].server, "remote");
  assert.equal(rules[1].strategy, "ipv4_only");
  assert.equal((config.dns as { final?: string }).final, "remote");
});

test('the outbound servers are resolved without the tunnel', () => {
  const config = singBoxSubscription(bundle, secure, { mode: 'all' });
  const route = config.route as { default_domain_resolver?: { server?: string; strategy?: string } };
  const servers = (config.dns as { servers?: Array<Record<string, unknown>> }).servers ?? [];
  const bootstrap = servers.find((server) => server.tag === 'bootstrap');

  // The CDN fallbacks are addressed by name. Resolving them through the
  // proxy asks the proxy for the address of the proxy, and the client ends
  // up with servers it cannot connect to.
  assert.equal(route.default_domain_resolver?.server, 'bootstrap');
  assert.ok(bootstrap, 'a bootstrap resolver must exist');
  assert.equal(bootstrap.detour, undefined, 'the bootstrap resolver must not depend on the tunnel');
  // The resolver for the node addresses bypasses the DNS router, so the
  // ipv4_only rule of the DNS section does not reach it. The strategy has
  // to be repeated here, or the answer for a node addressed by a name can
  // still carry an AAAA record that a phone without IPv6 cannot dial.
  assert.equal(route.default_domain_resolver?.strategy, 'ipv4_only');
});

test('the config uses current sing-box DNS and route formats', () => {
  const config = singBoxSubscription(bundle, secure, { mode: 'all' });

  // Legacy `address` servers and a missing default_domain_resolver are
  // deprecated from 1.12 and removed in 1.14: current cores refuse the config
  // outright unless a deprecated-behaviour environment variable is set.
  const servers = (config.dns as { servers?: Array<Record<string, unknown>> }).servers ?? [];
  for (const server of servers) {
    assert.equal(server.address, undefined, "legacy DNS server form is removed in sing-box 1.14");
    assert.ok(server.type, "each DNS server must declare its type");
  }
  const route = config.route as { default_domain_resolver?: unknown };
  assert.ok(route.default_domain_resolver, "sing-box 1.12+ requires a default_domain_resolver");
});

test('the selector defaults to AUTO and preserves ranked manual transports and credentials', () => {
  const config = singBoxSubscription(bundle, secure, { mode: 'all' });
  const selector = (config.outbounds as Array<Record<string, unknown>>)
    .find((outbound) => outbound.type === "selector") as Record<string, unknown>;
  assert.equal(selector.default, 'auto');
  assert.deepEqual(selector.outbounds, ['auto', 'de-hysteria2', 'de-cdn']);
  const outbounds = config.outbounds as Array<Record<string, unknown>>;
  const auto = outbounds.find((outbound) => outbound.tag === 'auto')!;
  assert.equal(auto.type, 'urltest');
  assert.deepEqual(auto.outbounds, ['de-hysteria2']);
  assert.equal(outbounds.find((outbound) => outbound.tag === 'de-hysteria2')?.password, bundle.xrayUuid);
  assert.equal(outbounds.find((outbound) => outbound.tag === 'de-cdn')?.uuid, bundle.xrayUuid);
});
