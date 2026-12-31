import assert from 'node:assert/strict';
import { test } from 'node:test';
import { STALL, addVerdicts, offerWords, openPage, readOffered, readOffers, seeRequest, silentNames, sortNames, stalledRequest } from '../browser/bez-recovery/stall-core.js';
import { createStallWatch } from '../browser/bez-recovery/stall-watch.js';

const event = (type: string, host: string, requestId: string, error?: string) => ({ type, url: `https://${host}/x`, requestId, error });
const RESET = 'net::ERR_CONNECTION_RESET';
const see = (events: [any, number][]) => events.reduce((page, [happened, at]) => seeRequest(page, happened, at), { ...openPage('a.org', 0), loaded: true });

test('a name is silent after a broken connection or six seconds of waiting', () => {
  const page = see([
    [event('sent', 'reset.org', '1'), 100], [event('failed', 'reset.org', '1', RESET), 200],
    [event('sent', 'hangs.org', '2'), 300],
    [event('sent', 'fine.org', '3'), 300], [event('answered', 'fine.org', '3'), 400],
    // The same name has answered another request, so it only takes its time.
    [event('sent', 'fine.org', '4'), 500],
    // A page's own name has its own card.
    [event('failed', 'a.org', '5', RESET), 500],
  ]);
  assert.deepEqual(silentNames(page, 1_200), { 'reset.org': [1_000] });
  assert.deepEqual(silentNames(page, 6_300), { 'reset.org': [6_100], 'hangs.org': [6_000] });
  // While the page itself has not come, the whole network may be at fault.
  assert.deepEqual(silentNames({ ...page, loaded: false }, 6_300), {});
});

test('blockers, certificates, unknown names and lost Wi-Fi are not silence', () => {
  for (const error of ['net::ERR_BLOCKED_BY_CLIENT', 'net::ERR_ABORTED', 'net::ERR_CERT_DATE_INVALID', 'net::ERR_NAME_NOT_RESOLVED', 'net::ERR_INTERNET_DISCONNECTED', 'net::ERR_NETWORK_CHANGED', 'net::ERR_CONNECTION_REFUSED']) {
    assert.deepEqual(silentNames(see([[event('failed', 'b.org', '1', error), 1]]), 9_000), {}, error);
  }
});

test('another port says nothing about the name on 443', () => {
  const at = (type: string, port: string, requestId: string, error?: string) => ({ type, url: `https://b.org:${port}/x`, requestId, error });
  assert.deepEqual(silentNames(see([[at('failed', '8443', '1', RESET), 1], [at('sent', '8443', '2'), 1]]), 9_000), {});
  // Neither does an answer there clear a name that is silent on 443; 443 spelled out is the usual port.
  assert.deepEqual(silentNames(see([[at('failed', '443', '1', RESET), 1_000], [at('answered', '8443', '2'), 2_000]]), 9_000), { 'b.org': [8_000] });
});

test('the client is asked once, and a refusal is final', () => {
  const names = { 'a.org': [1], 'b.org': [2], 'c.org': [3] };
  const asked = [{ host: 'a.org' }, { host: 'b.org' }];
  const verdicts = addVerdicts({}, asked, ['a.org'], 0);
  assert.deepEqual(sortNames(names, verdicts, ['c.org'], 5), { offer: ['a.org'], ask: [] });
  assert.deepEqual(sortNames(names, verdicts, [], 5).ask, [{ host: 'c.org', agesMs: [3] }]);
  assert.equal(sortNames(names, verdicts, [], STALL.verdictMs).ask.length, 3);
  // Without an answer the question is repeated sooner.
  assert.equal(sortNames(names, addVerdicts({}, asked, null, 0), [], STALL.retryMs).ask.length, 3);
});

const site = (host: string, change = {}) => ({ host, route: 'direct', running: true, group: null, country: null, chosen: false, held: null, exitConfirmed: null, countries: [], ...change });

test('only names that were asked and have no rule of the person can be offered', () => {
  const request = stalledRequest('s', [{ host: 'a.org', agesMs: [1] }, { host: 'b.org', agesMs: [1] }]);
  const reply = (sites: any, change = {}) => ({ version: 1, id: 's', status: 'ready', sites, ...change });
  assert.deepEqual(readOffered(reply([site('b.org'), site('other.org')]), request), ['b.org']);
  assert.deepEqual(readOffered(reply([site('a.org', { chosen: true }), site('b.org', { held: 'Claude' })]), request), []);
  assert.equal(readOffered(reply(undefined, { status: 'invalid_request' }), request), null);
  assert.deepEqual(readOffers({ 7: { page: 'a.org', hosts: ['b.org', 'not a name'] }, x: { page: 'a.org', hosts: ['b.org'] }, 8: { page: 'a.org', hosts: [] } }), { 7: { page: 'a.org', hosts: ['b.org'] } });
});

test('the number of names agrees with the word', () => {
  const title = (count: number) => offerWords(Array(count).fill('a.org')).title;
  assert.deepEqual([1, 2, 5, 11, 21, 22].map(title), ['1 домен не ответил', '2 домена не ответили', '5 доменов не ответили', '11 доменов не ответили', '21 домен не ответил', '22 домена не ответили']);
});

function fixture(offered: string[], stored: any = {}) {
  let now = 0;
  let see: any = null;
  let tick: any = null;
  const log = { asked: [] as any[], chosen: [] as any[], reloaded: [] as any[], declined: stored.declined, offers: stored.offers };
  const routes: Record<string, any> = {};
  const watch = createStallWatch({
    now: () => now, listen: (callback: any) => { see = callback; return () => { see = null; }; },
    schedule: (callback: any) => { tick = callback; return 1; }, cancel: () => { tick = null; },
    nativeMessage: async (request: any) => { log.asked.push(request.stalled.map((row: any) => row.host)); return { version: 1, id: request.id, status: 'ready', sites: request.stalled.filter((row: any) => offered.includes(row.host)).map((row: any) => site(row.host)) }; },
    sites: async (hosts: string[], choice?: string) => { if (choice) log.chosen.push([hosts, choice]); return { status: 'ready', sites: hosts.map(host => site(host, routes[host])) }; },
    loadOffers: async () => stored.offers, saveOffers: async (value: any) => { log.offers = value; },
    loadDeclined: async () => stored.declined, saveDeclined: async (value: any) => { log.declined = value; },
    show: async () => {}, reloadTab: async (tabId: number) => { log.reloaded.push(tabId); },
  });
  const settle = () => new Promise(resolve => setTimeout(resolve, 5));
  return {
    watch, log, routes, listening: () => see !== null,
    send: (tabId: number, type: string, host: string, error?: string) => see({ tabId, ...event(type, host, `${tabId}-${host}-${type}`, error) }),
    async page(tabId: number, hosts: string[]) {
      watch.open(tabId, 'https://a.org/');
      watch.loaded(tabId);
      hosts.forEach((host, at) => see({ tabId, ...event('failed', host, `${tabId}-${at}`, RESET) }));
      await settle();
    },
    async pass(ms: number) { for (const end = now + ms; now < end;) { now += STALL.tickMs; tick?.(); await settle(); } },
  };
}

test('silent names are offered, taken with one press, and the page is opened anew', async () => {
  const f = fixture(['b.org', 'c.org']);
  await f.page(1, ['b.org', 'c.org', 'down.org']);
  assert.deepEqual(await f.watch.view(1), { hosts: [] });
  await f.pass(STALL.tickMs);
  assert.deepEqual(f.log.asked, [['b.org', 'c.org', 'down.org']]);
  assert.deepEqual(await f.watch.view(1), { hosts: ['b.org', 'c.org'] });
  // In the meantime the person has set a rule for one of them.
  f.routes['c.org'] = { chosen: true };
  assert.equal((await f.watch.accept(1, ['b.org', 'c.org'])).status, 'ready');
  assert.deepEqual(f.log.chosen, [[['b.org'], 'proxy']]);
  assert.deepEqual(f.log.reloaded, [1]);
  assert.deepEqual(await f.watch.view(1), { hosts: [] });
});

test('requests are heard only while a page loads', async () => {
  const f = fixture(['b.org']);
  await f.page(1, ['b.org']);
  assert.equal(f.listening(), true);
  await f.pass(STALL.watchMs + STALL.tickMs * 2);
  assert.equal(f.listening(), false);
  assert.deepEqual(await f.watch.view(1), { hosts: ['b.org'] });
  assert.equal(f.log.asked.length, 1);
});

test('a refusal holds on every tab and after a restart', async () => {
  const f = fixture(['b.org', 'c.org']);
  await f.page(1, ['b.org']);
  await f.page(2, ['b.org', 'c.org']);
  await f.pass(STALL.tickMs * 2);
  await f.watch.decline(1, ['b.org']);
  assert.deepEqual(await f.watch.view(2), { hosts: ['c.org'] });
  const again = fixture(['b.org', 'c.org'], { declined: f.log.declined });
  await again.page(1, ['b.org']);
  await again.pass(STALL.tickMs * 2);
  assert.deepEqual(again.log.asked, []);
});

test('an offer outlives the worker, and leaves with its page', async () => {
  const f = fixture([], { offers: { 1: { page: 'a.org', hosts: ['b.org'] } } });
  assert.deepEqual(await f.watch.view(1), { hosts: ['b.org'] });
  f.watch.open(1, 'https://a.org/next', true);
  assert.deepEqual(await f.watch.view(1), { hosts: ['b.org'] });
  f.watch.open(1, 'https://other.org/');
  assert.deepEqual(await f.watch.view(1), { hosts: [] });
});

test('an offer is withdrawn when the name answers or turns out to be unknown to DNS', async () => {
  const f = fixture(['b.org', 'c.org']);
  await f.page(1, ['b.org', 'c.org']);
  await f.pass(STALL.tickMs * 2);
  f.send(1, 'answered', 'b.org');
  f.send(1, 'failed', 'c.org', 'net::ERR_NAME_NOT_RESOLVED');
  await f.pass(STALL.tickMs);
  assert.deepEqual(await f.watch.view(1), { hosts: [] });
});

test('a choice of the person ends the offer for good, and a press is about what was shown', async () => {
  const f = fixture(['b.org', 'c.org']);
  await f.page(1, ['b.org', 'c.org']);
  await f.pass(STALL.tickMs * 2);
  assert.deepEqual((await f.watch.accept(1, ['b.org'])).hosts, ['c.org']);
  assert.deepEqual(f.log.chosen, [[['b.org'], 'proxy']]);
  await f.watch.settled(['c.org']);
  await f.pass(STALL.tickMs * 2);
  assert.deepEqual(await f.watch.view(1), { hosts: [] });
});

test('an offer never holds more names than one press can take', async () => {
  const names = Array.from({ length: 70 }, (_, at) => `n${at}.org`);
  const f = fixture(names);
  await f.page(1, names);
  await f.pass(STALL.tickMs * 12);
  assert.equal((await f.watch.view(1)).hosts.length, 64);
});

test('a new screen of the same document keeps what was seen, and http is not watched', async () => {
  const f = fixture(['b.org']);
  await f.page(1, ['b.org']);
  f.watch.open(1, 'https://a.org/next', true);
  await f.pass(STALL.tickMs);
  assert.deepEqual(f.log.asked, [['b.org']]);
  f.watch.open(2, 'http://a.org/', true);
  f.send(2, 'failed', 'b.org', RESET);
  await f.pass(STALL.tickMs);
  assert.deepEqual(await f.watch.view(2), { hosts: [] });
});
