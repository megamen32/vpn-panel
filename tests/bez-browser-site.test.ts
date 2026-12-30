import assert from 'node:assert/strict';
import test from 'node:test';
import { readSiteReply, siteHost, siteMessage, siteModel, siteRequest, validChoice } from '../browser/bez-recovery/site-core.js';
import { createSiteController } from '../browser/bez-recovery/site-controller.js';

const site = (overrides = {}) => ({
  host: 'a.org', route: 'direct', running: true, group: null, country: null, chosen: false, held: null,
  exitConfirmed: null, countries: [{ code: 'us', label: 'США' }], ...overrides,
});
const reply = (request: any, overrides = {}) => ({ version: 1, id: request.id, ok: true, status: 'ready', site: site(overrides) });
const labels = (value: any) => [siteModel(value).button].map((button: any) => button.choice);

test('a rule needs only a public host name', () => {
  assert.equal(siteHost('http://A.org:8080/x?token=1'), 'a.org');
  for (const url of ['chrome://extensions', 'https://localhost/', 'http://192.168.1.1/', 'file:///x', '', undefined]) assert.equal(siteHost(url as string), null);
  assert.deepEqual(siteRequest('s', 'a.org', undefined), { version: 1, id: 's', op: 'site', host: 'a.org' });
  assert(validChoice('only-us') && !validChoice('only-') && !validChoice('block') && !validChoice(undefined as any));
});

test('only a route other than the current one is offered', () => {
  assert.deepEqual(labels(site({ route: 'proxy' })), ['direct']);
  assert.deepEqual(labels(site({ route: 'direct' })), ['proxy']);
  // Never two buttons and never none: a closed or mixed route can be opened through the VPN.
  assert.deepEqual(labels(site({ route: 'conditional' })), ['proxy']);
  assert.deepEqual(labels(site({ route: 'block' })), ['proxy']);
  assert.deepEqual(labels(site({ route: 'proxy', held: 'AI' })), ['direct-unguarded']);
  assert.deepEqual(labels(site({ route: 'direct', held: 'AI' })), ['proxy']);
  assert.equal(siteModel(site()).canReset, false);
  assert.equal(siteModel(site({ chosen: true })).canReset, true);
  assert.equal(siteModel(site({ route: 'proxy', country: 'us' })).way, 'Через VPN, только США');
  assert.equal(siteModel(site({ running: false })).way, 'BezVPN выключен');
  assert.equal(siteModel(null).button, null);
});

test('the window does not say "through the VPN" when Chrome goes past it', () => {
  const past = siteModel(site({ route: 'proxy' }), true);
  assert.equal(past.way, 'Мимо BezVPN');
  assert.match(past.detail, /через VPN/);
});

test('a checked country is left only after a warning', () => {
  for (const guarded of [{ held: 'AI' }, { country: 'us' }]) assert.match(siteModel(site({ route: 'proxy', ...guarded })).button.warning, /настоящую страну/);
  assert.equal(siteModel(site({ route: 'proxy' })).button.warning, '');
});

test('a route that stayed the same after a choice is explained', () => {
  assert.match(siteMessage('ready', site({ route: 'proxy' }), 'direct'), /правило сильнее/);
  assert.equal(siteMessage('ready', site({ route: 'direct' }), 'direct'), '');
  assert.match(siteMessage('ready', site({ route: 'proxy', held: 'AI' })), /«AI» следит/);
  assert.match(siteMessage('ready', site({ route: 'direct', held: 'AI' })), /настоящую страну/);
});

test('a foreign, malformed or old answer never becomes a route', () => {
  const request = siteRequest('s', 'a.org', undefined);
  assert.equal(readSiteReply(reply(request), request).site.route, 'direct');
  for (const bad of [null, { ...reply(request), id: 'x' }, reply(request, { host: 'b.org' }), reply(request, { route: 'maybe' }), reply(request, { countries: [{ code: 'us' }] })]) {
    assert.deepEqual(readSiteReply(bad, request), { status: 'error', site: null });
  }
  const old = readSiteReply({ version: 1, id: 's', ok: false, status: 'invalid_request' }, request);
  assert.match(siteMessage(old.status, old.site), /Обновите BezVPN/);
});

function world(answers: (request: any) => any, url = 'https://a.org/page') {
  const log: string[] = [], tab = { url };
  const controller = createSiteController({
    now: () => 1, wait: async () => {}, readTab: async () => ({ ...tab }),
    reloadTab: async () => { log.push('reload'); },
    nativeMessage: async (request: any) => { log.push(request.choice ?? 'check'); return answers(request); },
  });
  return { controller, log, tab };
}

test('a choice is applied once and the page is opened again', async () => {
  const { controller, log } = world(request => reply(request, { route: 'proxy', chosen: true }));
  const [first, second] = await Promise.all([controller.choose(1, 'a.org', 'proxy'), controller.choose(1, 'a.org', 'direct')]);
  assert.equal(first.site.route, 'proxy');
  assert.equal(second.status, 'busy');
  assert.deepEqual(log, ['proxy', 'reload']);
});

test('nothing is changed or reloaded for a page that is no longer there', async () => {
  const moved = world(request => reply(request), 'https://b.org/');
  assert.equal((await moved.controller.choose(1, 'a.org', 'direct')).status, 'page_changed');
  assert.deepEqual(moved.log, []);
  const leaving = world(request => { leaving.tab.url = 'https://b.org/'; return reply(request); });
  await leaving.controller.choose(1, 'a.org', 'direct');
  assert.deepEqual(leaving.log, ['direct']);
  const refused = world(request => ({ version: 1, id: request.id, ok: false, status: 'busy' }));
  assert.equal((await refused.controller.choose(1, 'a.org', 'direct')).status, 'busy');
  assert.deepEqual(refused.log, ['direct']);
});

test('a country closes the site until its exit is seen, then the page opens', async () => {
  let asked = 0;
  const { controller, log } = world(request => reply(request, { route: 'proxy', country: 'us', chosen: true, running: true, exitConfirmed: ++asked === 3 }));
  const result = await controller.choose(1, 'a.org', 'only-us');
  assert.match(siteMessage(result.status, result.site), /закрыт, пока/);
  await new Promise(resolve => setTimeout(resolve, 20));
  assert.deepEqual(log, ['only-us', 'check', 'check', 'reload']);
});
