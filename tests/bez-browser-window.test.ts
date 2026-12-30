import assert from 'node:assert/strict';
import test from 'node:test';
import { browserCard, failure } from '../browser/bez-recovery/popup-core.js';
import { addSeen, followSite, hostRows, hostsMessage, MAX_HOSTS } from '../browser/bez-recovery/page-hosts-core.js';
import { createPageHosts } from '../browser/bez-recovery/page-hosts.js';
import { createSiteController } from '../browser/bez-recovery/site-controller.js';

const site = (host: string, route = 'direct', held: string | null = null) => ({
  host, route, running: true, group: null, country: null, chosen: false, held, exitConfirmed: null, countries: [],
});
const link = (status: string, connected: boolean, joinable = false) => ({ status, connected, joinable, enabled: true });

test('the window speaks of joining Chrome only when Chrome goes past the client', () => {
  const none = { enabled: false, canDisable: false, status: 'off' };
  assert.equal(browserCard(none, link('ready', true), true), null);
  assert.equal(browserCard(none, link('disconnected', false), false), null, 'the client is off');
  assert.equal(browserCard(none, link('disabled', true), true), null);
  assert.deepEqual(browserCard(none, link('disconnected', false, true), true)?.button, { label: 'Подключить этот Chrome', enable: true });
  assert.equal(browserCard(none, link('disabled', false), true)?.button, null);
  // The setting is in the profile: it can always be taken off.
  for (const status of ['ready', 'unavailable', 'changed', 'blocked']) assert.equal(browserCard({ enabled: true, canDisable: true, status }, link('ready', true), true)?.button?.enable, false);
});

test('a page that did not open is the main news, with the way tried and the reason', () => {
  const direct = { ...site('a.org'), chosen: true };
  const said = (status: string, options = {}) => failure(status, options as any)?.text;
  for (const quiet of ['unobserved', 'loading', 'loaded', 'recovered']) assert.equal(failure(quiet, { site: direct }), null);
  assert.match(said('disabled', { site: direct })!, /^Пробовали напрямую\. Для сайта стоит ваше правило «напрямую»/);
  // The person's own rule is the reason, whatever else went wrong.
  assert.match(said('native_unavailable', { site: direct })!, /ваше правило/);
  assert.match(said('disabled', { site: site('a.org'), connection: link('ready', true) })!, /В профиле BezVPN/);
  assert.match(said('disabled', { site: site('a.org'), connection: link('disabled', true) })!, /выключена в BezVPN/);
  assert.equal(said('failed', { site: site('a.org', 'proxy') }), 'Пробовали через VPN.');
  assert.match(said('proxy_failed', { site: site('a.org') })!, /тоже не отвечает/);
  assert.equal(said('proxy_failed', { site: site('a.org', 'proxy') }), 'Пробовали через VPN. Возможно, дело в самом сайте.');
  assert.match(said('failed', { site: direct, bypass: true })!, /мимо BezVPN/);
  assert.equal(failure('probing', { site: site('a.org') } as any)?.trying, true);
  assert.match(said('something_new')!, /не закончилась/);
});

test('names of a page are few, public and without addresses', () => {
  let seen = {};
  for (const url of ['https://a.org/', 'https://cdn.a.org/x?token=1', 'https://b.org/', 'http://127.0.0.1/', 'data:,x']) seen = addSeen(seen, 'a.org', url, 'seen');
  assert.deepEqual(seen, { 'cdn.a.org': 'seen', 'b.org': 'seen' });
  for (let n = 0; n < 100; n++) seen = addSeen(seen, 'a.org', `https://n${n}.org/`, 'seen');
  assert.equal(Object.keys(seen).length, MAX_HOSTS);
  const once = addSeen({}, 'a.org', 'https://c.org/', 'ok');
  assert.equal(addSeen(once, 'a.org', 'https://c.org/2', 'failed'), once);
});

test('every name has one button, broken names stand first', () => {
  const seen = { 'z.org': 'ok', 'cdn.a.org': 'seen', 'broken.org': 'failed', 'later.org': 'seen' };
  const routes = { 'z.org': site('z.org', 'proxy'), 'cdn.a.org': site('cdn.a.org'), 'broken.org': site('broken.org') };
  assert.deepEqual(hostRows(seen, 'a.org', routes).map((row: any) => [row.host, row.button.choice]), [['broken.org', 'proxy'], ['cdn.a.org', 'proxy'], ['z.org', 'direct']]);
  assert.deepEqual(followSite(seen, 'proxy', routes)?.hosts, ['cdn.a.org', 'broken.org']);
});

test('names with a checked country are not sent directly in bulk', () => {
  const seen = { 'b.org': 'ok', 'c.org': 'ok', 'ai.org': 'ok' };
  const routes = { 'b.org': site('b.org', 'proxy'), 'c.org': site('c.org', 'proxy'), 'ai.org': site('ai.org', 'proxy', 'AI') };
  assert.deepEqual(followSite(seen, 'direct', routes)?.hosts, ['b.org', 'c.org']);
  const own = { ...routes, 'b.org': { ...routes['b.org'], country: 'us' } };
  assert.equal(followSite(seen, 'direct', own), null, 'a country chosen for one name counts too');
  assert.match((hostRows(seen, 'a.org', routes)[0] as any).button.warning, /настоящую/);
  assert.equal(followSite(seen, 'conditional', routes), null);
  assert.match(hostsMessage({ status: 'ready', count: 1, changed: true, choice: 'direct', sites: [routes['b.org']] } as any), /правило сильнее/);
});

test('nothing is watched before the person asks nor after the window closes', async () => {
  const log: string[] = [];
  let see: any, state: any, tick: any;
  const hosts = createPageHosts({
    listen: (callback: any) => { log.push('listen'); see = callback; return () => log.push('stop'); },
    loaded: async () => ['https://b.org/'],
    ask: async (names: string[], choice?: string) => { log.push(`${choice ?? 'read'} ${names}`); return { status: 'ready', sites: names.map(name => site(name, choice)) }; },
    reload: async () => { log.push('reload'); }, schedule: (callback: any) => { tick = callback; return 1; }, cancel: () => {}, show: (next: any) => { state = next; },
  });
  hosts.forget('a.org');
  assert.deepEqual(log, []);
  await hosts.open();
  tick(); await new Promise(resolve => setTimeout(resolve));
  see('https://c.org/', 'failed'); tick(); await new Promise(resolve => setTimeout(resolve));
  await hosts.choose(['c.org'], 'proxy');
  assert.equal(state.routes['c.org'].route, 'proxy');
  assert.equal(state.changed, true);
  hosts.close();
  assert.deepEqual(log, ['listen', 'read b.org', 'read c.org', 'proxy c.org', 'stop']);
});

test('several names are one request and a wrong list is never sent', async () => {
  const sent: any[] = [];
  const controller = createSiteController({
    now: () => 1, wait: async () => {}, readTab: async () => ({ url: 'https://a.org/' }), reloadTab: async () => { throw new Error('no reload'); },
    nativeMessage: async (request: any) => { sent.push(request); return { version: 1, id: request.id, ok: true, status: 'ready', sites: request.hosts.map((host: string) => site(host, request.choice)) }; },
  });
  const answer = await controller.many(['b.org', 'c.org'], 'proxy');
  assert.deepEqual(answer.sites.map((row: any) => row.route), ['proxy', 'proxy']);
  for (const [hosts, choice] of [[[], undefined], [['localhost'], undefined], [['https://b.org'], undefined], [['b.org'], 'only-us'], [['b.org', 'c.org'], 'direct-unguarded'], ['b.org', undefined]] as any[]) assert.equal((await controller.many(hosts, choice)).status, 'error');
  assert.equal(sent.length, 1);
});
