import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import { initialState, normalizeTarget, reduce, restoreState, publicView, LIMITS } from '../browser/bez-recovery/core.js';
import { createController } from '../browser/bez-recovery/controller.js';
import { createNativeTransport } from '../browser/bez-recovery/native-transport.js';

const NOW = 1_800_000_000_000;
const URL = 'https://example.org/account?token=private#section';
const navigate = (state, overrides = {}) => reduce(state, { type: 'navigate', tabId: 7, requestId: 'web-1', method: 'GET', frameId: 0, resourceType: 'main_frame', url: URL, now: NOW, ...overrides }).state;
const failed = (state, overrides = {}) => reduce(state, { type: 'failed', tabId: 7, requestId: 'web-1', method: 'GET', frameId: 0, resourceType: 'main_frame', url: URL, error: 'net::ERR_CONNECTION_TIMED_OUT', now: NOW + 1, ...overrides });
const repaired = (id, overrides = {}) => ({ version: 1, id, ok: true, status: 'repaired', host: 'example.org', expiresAt: NOW / 1000 + 86400, ...overrides });

test('only public HTTPS default-port targets are accepted', () => {
  assert.equal(normalizeTarget('https://EXAMPLE.org.:443/a').host, 'example.org');
  for (const url of ['http://example.org', 'https://a:b@example.org', 'https://localhost', 'https://127.0.0.1', 'https://2130706433', 'https://[::1]', 'https://printer.local', 'https://host.home.arpa', 'https://a.internal', 'https://example.org:8443', 'https://example.org/\n', 'file:///tmp/x']) assert.equal(normalizeTarget(url), null, url);
});

test('failure reduction is pure and only hostname goes to native', () => {
  const state = navigate(initialState());
  const before = JSON.stringify(state);
  const result = failed(state);
  assert.equal(JSON.stringify(state), before);
  assert.equal(result.effects.length, 1);
  assert.deepEqual(result.effects[0].request, { version: 1, id: result.effects[0].id, op: 'repair', host: 'example.org', method: 'GET' });
  assert(!JSON.stringify(result.effects).includes('token'));
  assert(!JSON.stringify(publicView(result.state, 7)).includes('token'));
});

test('no native call for POST, subresources, absent navigation or certificate/abort failures', () => {
  assert.equal(failed(initialState()).effects.length, 0);
  for (const override of [{ method: 'POST' }, { frameId: 1 }, { resourceType: 'xmlhttprequest' }, { error: 'net::ERR_CERT_AUTHORITY_INVALID' }, { error: 'net::ERR_ABORTED' }, { error: 'net::ERR_BLOCKED_BY_ADMINISTRATOR' }]) {
    assert.equal(failed(navigate(initialState()), override).effects.length, 0, JSON.stringify(override));
  }
});

test('an unknown browser error only starts independent checks; it never authorizes a retry', () => {
  const result = failed(navigate(initialState()), { error: 'future Chrome network description' });
  assert.equal(result.effects[0].type, 'native');
  assert(!result.effects.some(effect => effect.type === 'reload'));
});

test('manual recovery uses the same flow when automatic recovery is off', () => {
  const state = navigate(initialState(false));
  const failure = failed(state);
  assert.equal(failure.effects.length, 0);
  const manual = reduce(failure.state, { type: 'manual', tabId: 7, now: NOW + 2 });
  assert.equal(manual.effects[0].request.host, 'example.org');
  assert.equal(manual.effects[0].request.method, 'GET');
});

test('same-domain failures join one probe, and new failures respect cooldown', () => {
  let state = navigate(initialState());
  state = navigate(state, { tabId: 8, requestId: 'web-2' });
  const first = failed(state);
  const second = failed(first.state, { tabId: 8, requestId: 'web-2', now: NOW + 2 });
  assert.equal(second.effects.length, 0);
  assert.equal(Object.keys(second.state.jobs).length, 1);
  assert.equal(Object.values(second.state.jobs)[0].members.length, 2);
  const id = first.effects[0].id;
  state = reduce(second.state, { type: 'native_reply', id, reply: repaired(id), now: NOW + 3 }).state;
  state = navigate(state, { tabId: 9, requestId: 'web-3', now: NOW + 4 });
  const later = failed(state, { tabId: 9, requestId: 'web-3', now: NOW + 5 });
  assert.equal(later.effects.length, 0);
  assert.equal(later.state.tabs[9].status, 'cooldown');
});

test('only a matching native repair with future expiry can request tab checks', () => {
  const start = failed(navigate(initialState()));
  const id = start.effects[0].id;
  for (const reply of [null, {}, repaired(id, { id: 'foreign' }), repaired(id, { host: 'evil.example' }), repaired(id, { ok: false }), repaired(id, { expiresAt: NOW / 1000 - 1 }), repaired(id, { expiresAt: 'tomorrow' }), repaired(id, { status: 'direct_available' })]) {
    assert.equal(reduce(start.state, { type: 'native_reply', id, reply, now: NOW + 2 }).effects.length, 0, JSON.stringify(reply));
  }
  assert.equal(reduce(start.state, { type: 'native_reply', id, reply: repaired(id), now: NOW + 2 }).effects[0].type, 'check_tab');
});

test('closed, completed and navigated-away tabs are not retried', () => {
  const start = failed(navigate(initialState()));
  const id = start.effects[0].id;
  for (const event of [
    { type: 'closed', tabId: 7 },
    { type: 'completed', tabId: 7, requestId: 'web-1' },
    { type: 'tab_changed', tabId: 7, url: 'https://elsewhere.org/' },
    { type: 'navigate', tabId: 7, requestId: 'new-request', method: 'GET', frameId: 0, resourceType: 'main_frame', url: URL },
  ]) {
    const changed = reduce(start.state, { ...event, now: NOW + 2 }).state;
    assert.equal(reduce(changed, { type: 'native_reply', id, reply: repaired(id), now: NOW + 3 }).effects.length, 0);
  }
});

test('retries happen once and only after checking the exact current page', () => {
  let result = failed(navigate(initialState()));
  const id = result.effects[0].id;
  result = reduce(result.state, { type: 'native_reply', id, reply: repaired(id), now: NOW + 2 });
  const check = result.effects[0];
  const wrong = reduce(result.state, { ...check, type: 'tab_checked', observed: { url: 'https://elsewhere.org/', status: 'complete' }, now: NOW + 3 });
  assert.equal(wrong.effects.length, 0);
  result = reduce(result.state, { ...check, type: 'tab_checked', observed: { url: URL, status: 'complete' }, now: NOW + 3 });
  assert.equal(result.effects[0].type, 'reload');
  result.state = navigate(result.state, { requestId: 'retry-request', now: NOW + 4 });
  const again = failed(result.state, { requestId: 'retry-request', now: NOW + 5 });
  assert.equal(again.effects.length, 0);
  assert.equal(again.state.tabs[7].retried, true);
});

test('turning automation off during probes leaves a manual recovery action', () => {
  let result = failed(navigate(initialState()));
  const id = result.effects[0].id;
  result = reduce(result.state, { type: 'set_automatic', value: false, now: NOW + 2 });
  result = reduce(result.state, { type: 'native_reply', id, reply: repaired(id), now: NOW + 3 });
  assert.equal(result.effects.length, 0);
  assert.equal(publicView(result.state, 7).canRepair, true);
  result = reduce(result.state, { type: 'manual', tabId: 7, now: NOW + 4 });
  assert.equal(result.effects[0].type, 'check_tab');
});

test('session restore bounds state and never replays uncertain native operations', () => {
  const start = failed(navigate(initialState()));
  const restored = restoreState(JSON.parse(JSON.stringify(start.state)), NOW + 50);
  assert.equal(Object.keys(restored.jobs).length, 0);
  assert.equal(restored.tabs[7].status, 'interrupted');
  assert.equal(failed(restored, { now: NOW + 51 }).effects.length, 0);
  let many = initialState();
  for (let tabId = 0; tabId < LIMITS.maxTabs + 30; tabId++) many = navigate(many, { tabId, requestId: `r-${tabId}`, now: NOW + tabId });
  assert.equal(Object.keys(many.tabs).length, LIMITS.maxTabs);
  assert.deepEqual(restoreState({ schema: 99, tabs: 'bad' }, NOW).tabs, {});
});

test('rate limit is shared across domains', () => {
  let state = initialState();
  for (let i = 0; i < LIMITS.maxPerMinute; i++) {
    const url = `https://site${i}.example.org/`;
    state = navigate(state, { tabId: i, requestId: `req-${i}`, url, now: NOW + i * 10 });
    let result = failed(state, { tabId: i, requestId: `req-${i}`, url, now: NOW + i * 10 + 1 });
    assert.equal(result.effects[0].type, 'native');
    state = reduce(result.state, { type: 'native_failed', id: result.effects[0].id, now: NOW + i * 10 + 2 }).state;
  }
  const url = 'https://last.example.org/';
  state = navigate(state, { tabId: 99, requestId: 'last', url, now: NOW + 100 });
  const blocked = failed(state, { tabId: 99, requestId: 'last', url, now: NOW + 101 });
  assert.equal(blocked.effects.length, 0);
  assert.equal(blocked.state.tabs[99].status, 'rate_limited');
});

const deferred = () => { let resolve; const promise = new Promise(r => { resolve = r; }); return { promise, resolve }; };
const turns = async () => { for (let n = 0; n < 8; n++) await new Promise(resolve => setImmediate(resolve)); };

test('effect adapter catches a navigation race while current-tab lookup is pending', async () => {
  const lookup = deferred();
  const reply = deferred();
  const reloads = [];
  const messages = [];
  const controller = createController({
    now: () => NOW,
    loadSession: async () => null,
    loadAutomatic: async () => true,
    saveSession: async () => {},
    saveAutomatic: async () => {},
    nativeMessage: async message => { messages.push(message); return reply.promise; },
    readTab: async () => lookup.promise,
    reloadTab: async id => { reloads.push(id); },
    paint: async () => {},
  });
  await controller.ready;
  await controller.dispatch({ type: 'navigate', tabId: 7, requestId: 'one', method: 'GET', frameId: 0, resourceType: 'main_frame', url: URL });
  await controller.dispatch({ type: 'failed', tabId: 7, requestId: 'one', method: 'GET', frameId: 0, resourceType: 'main_frame', url: URL, error: 'timeout' });
  await turns();
  reply.resolve(repaired(messages[0].id));
  await turns();
  await controller.dispatch({ type: 'navigate', tabId: 7, requestId: 'two', method: 'GET', frameId: 0, resourceType: 'main_frame', url: 'https://elsewhere.org/' });
  lookup.resolve({ url: URL, status: 'complete' });
  await turns();
  assert.deepEqual(reloads, []);
});

test('effect adapter performs one confirmed reload and does not repeat a failed retry', async () => {
  const reloads = [];
  const messages = [];
  const writes = [];
  const controller = createController({
    now: () => NOW,
    loadSession: async () => null,
    loadAutomatic: async () => true,
    saveSession: async state => { writes.push(structuredClone(state)); },
    saveAutomatic: async () => {},
    nativeMessage: async message => { messages.push(message); return repaired(message.id); },
    readTab: async () => ({ url: URL, status: 'complete' }),
    reloadTab: async id => { assert.equal(writes.at(-1).tabs[id].retried, true); reloads.push(id); },
    paint: async () => {},
  });
  await controller.ready;
  await controller.dispatch({ type: 'navigate', tabId: 7, requestId: 'one', method: 'GET', frameId: 0, resourceType: 'main_frame', url: URL });
  await controller.dispatch({ type: 'failed', tabId: 7, requestId: 'one', method: 'GET', frameId: 0, resourceType: 'main_frame', url: URL, error: 'timeout' });
  await turns();
  assert.deepEqual(reloads, [7]);
  await controller.dispatch({ type: 'navigate', tabId: 7, requestId: 'retry', method: 'GET', frameId: 0, resourceType: 'main_frame', url: URL });
  await controller.dispatch({ type: 'failed', tabId: 7, requestId: 'retry', method: 'GET', frameId: 0, resourceType: 'main_frame', url: URL, error: 'timeout' });
  await controller.dispatch({ type: 'manual', tabId: 7 });
  await turns();
  assert.equal(messages.length, 1);
  assert.deepEqual(reloads, [7]);
  assert.equal(controller.view(7).status, 'retry_failed');
});

test('effect adapter checks again immediately before reload and respects a closed tab', async () => {
  const finalRead = deferred();
  const reloads = [];
  let reads = 0;
  const controller = createController({
    now: () => NOW,
    loadSession: async () => null,
    loadAutomatic: async () => true,
    saveSession: async () => {},
    saveAutomatic: async () => {},
    nativeMessage: async message => repaired(message.id),
    readTab: async () => ++reads === 1 ? { url: URL, status: 'complete' } : finalRead.promise,
    reloadTab: async id => { reloads.push(id); },
    paint: async () => {},
  });
  await controller.ready;
  await controller.dispatch({ type: 'navigate', tabId: 7, requestId: 'one', method: 'GET', frameId: 0, resourceType: 'main_frame', url: URL });
  await controller.dispatch({ type: 'failed', tabId: 7, requestId: 'one', method: 'GET', frameId: 0, resourceType: 'main_frame', url: URL, error: 'timeout' });
  await turns();
  assert.equal(reads, 2);
  await controller.dispatch({ type: 'closed', tabId: 7 });
  finalRead.resolve({ url: URL, status: 'complete' });
  await turns();
  assert.deepEqual(reloads, []);
});

test('a failed persistence write prevents native side effects', async () => {
  const messages = [];
  let fail = false;
  const controller = createController({ now: () => NOW, loadSession: async () => null, loadAutomatic: async () => true, saveSession: async () => { if (fail) throw new Error('disk'); }, saveAutomatic: async () => {}, nativeMessage: async message => { messages.push(message); }, readTab: async () => null, reloadTab: async () => {}, paint: async () => {} });
  await controller.ready;
  await controller.dispatch({ type: 'navigate', tabId: 7, requestId: 'one', method: 'GET', frameId: 0, resourceType: 'main_frame', url: URL });
  fail = true;
  await controller.dispatch({ type: 'failed', tabId: 7, requestId: 'one', method: 'GET', frameId: 0, resourceType: 'main_frame', url: URL, error: 'timeout' });
  await turns();
  assert.deepEqual(messages, []);
});

test('native status distinguishes an installed but disabled/disconnected client from missing integration', async () => {
  for (const fixture of [
    { status: 'ready', ok: true, enabled: true, connected: true },
    { status: 'disabled', ok: false, enabled: false, connected: true },
    { status: 'disconnected', ok: false, enabled: true, connected: false },
    { status: 'unsupported', ok: false, enabled: false, connected: false },
  ]) {
    const messages = [];
    const controller = createController({
      now: () => NOW,
      loadSession: async () => null,
      loadAutomatic: async () => true,
      saveSession: async () => {},
      saveAutomatic: async () => {},
      nativeMessage: async message => { messages.push(message); return { version: 1, id: message.id, ...fixture }; },
      readTab: async () => null,
      reloadTab: async () => assert.fail('Readiness checks never reload a tab'),
      paint: async () => {},
    });
    await controller.ready;
    await controller.refreshConnection();
    assert.deepEqual(controller.view(7).connection, { status: fixture.status, enabled: fixture.enabled, connected: fixture.connected, joinable: false });
    assert.equal(messages.length, 1);
    assert.equal(messages[0].op, 'status');
    assert(!Object.hasOwn(messages[0], 'host'));
  }
});

test('UI timeout expires the navigation attempt while a late native reply cannot reload', () => {
  const start = failed(navigate(initialState()));
  const id = start.effects[0].id;
  const expired = reduce(start.state, { type: 'native_pending', id, now: NOW + LIMITS.jobMs + 2 });
  assert.equal(expired.state.tabs[7].status, 'background_pending');
  assert.equal(Object.keys(expired.state.jobs).length, 0);
  assert.equal(expired.effects.length, 0);
  const late = reduce(expired.state, { type: 'native_reply', id, reply: repaired(id), now: NOW + LIMITS.jobMs + 100 });
  assert.equal(late.effects.length, 0);
  assert.equal(late.state.tabs[7].status, 'finished_no_retry');
});

test('native repair ports stay alive after UI timeout and remain bounded until completion', async () => {
  const ports = [];
  const timers = [];
  const stale = [];
  const transport = createNativeTransport({
    connect: () => {
      const callbacks = { message: [], disconnect: [] };
      const port = {
        onMessage: { addListener: fn => callbacks.message.push(fn) },
        onDisconnect: { addListener: fn => callbacks.disconnect.push(fn) },
        postMessage: message => { port.request = message; },
        disconnect: () => { port.disconnects++; },
        reply: message => callbacks.message.forEach(fn => fn(message)),
        disconnects: 0,
      };
      ports.push(port);
      return port;
    },
    schedule: (callback, delay) => { timers.push({ callback, delay }); return timers.length - 1; },
    cancel: () => {},
    consumeError: () => {},
    onStale: id => stale.push(id),
  });
  const request = id => ({ version: 1, id, op: 'repair', host: 'example.org', method: 'GET' });
  let firstSettled = false;
  const first = transport(request('one')).then(reply => { firstSettled = true; return reply; });
  const second = transport(request('two'));
  assert.equal(timers[0].delay, LIMITS.jobMs);
  timers[0].callback();
  timers[1].callback();
  await turns();
  assert.deepEqual(stale, ['one', 'two']);
  assert.equal(firstSettled, false);
  assert(ports.every(port => port.disconnects === 0));
  assert.equal((await transport(request('three'))).status, 'busy');
  assert.equal(ports.length, 2);
  ports[0].reply(repaired('one'));
  assert.equal((await first).status, 'repaired');
  assert.equal(ports[0].disconnects, 1);
  const third = transport(request('three'));
  assert.equal(ports.length, 3);
  ports[1].reply(repaired('two'));
  ports[2].reply(repaired('three'));
  await Promise.all([second, third]);
  const statusRequest = transport({ version: 1, id: 'status', op: 'status' });
  const rejection = assert.rejects(statusRequest, /unavailable/u);
  assert.equal(timers.at(-1).delay, 10_000);
  timers.at(-1).callback();
  await rejection;
  assert.equal(ports.at(-1).disconnects, 1);
});

test('extension binds the native identity and registers Voice only after consent', async () => {
  const dir = new globalThis.URL('../browser/bez-recovery/', import.meta.url);
  const manifest = JSON.parse(await readFile(new globalThis.URL('manifest.json', dir), 'utf8'));
  const identity = JSON.parse(await readFile(new globalThis.URL('identity.json', dir), 'utf8'));
  assert.equal(manifest.key, identity.public_key);
  assert.equal(manifest.manifest_version, 3);
  assert.deepEqual(manifest.host_permissions, ['https://*/*']);
  assert(manifest.permissions.includes('proxy'));
  assert.equal(manifest.optional_permissions, undefined);
  assert.equal(manifest.incognito, 'not_allowed');
  assert(manifest.permissions.includes('scripting'));
  assert.equal(manifest.content_scripts, undefined);
  for (const forbidden of ['debugger', 'cookies', 'webRequestBlocking']) assert(!manifest.permissions.includes(forbidden));
  const core = await readFile(new globalThis.URL('core.js', dir), 'utf8');
  assert(!core.includes('chrome.'));
  assert(!core.includes('Date.now'));
});

test('browser ingress proof accompanies repair and the same lease gates the final reload', async () => {
  const lease = {}; const messages = []; const authorized = []; const reloads = [];
  const browserProxy = {
    ready: Promise.resolve(), view: () => ({ enabled: true, active: true, status: 'ready' }),
    prepareRequest: async request => ({ request: { ...request, browserIngress: { port: 28100, revision: 'a'.repeat(64) } }, lease }),
    authorizeReload: async value => { authorized.push(value); return value === lease; },
    isCurrent: value => value === lease,
  };
  const controller = createController({ browserProxy, now: () => NOW, loadSession: async () => null, loadAutomatic: async () => true, saveSession: async () => {}, saveAutomatic: async () => {}, nativeMessage: async message => { messages.push(message); return repaired(message.id); }, readTab: async () => ({ url: URL, status: 'complete' }), reloadTab: async id => { reloads.push(id); }, paint: async () => {} });
  await controller.ready;
  await controller.dispatch({ type: 'navigate', tabId: 7, requestId: 'one', method: 'GET', frameId: 0, resourceType: 'main_frame', url: URL });
  await controller.dispatch({ type: 'failed', tabId: 7, requestId: 'one', method: 'GET', frameId: 0, resourceType: 'main_frame', url: URL, error: 'timeout' });
  await turns();
  assert.deepEqual(messages[0].browserIngress, { port: 28100, revision: 'a'.repeat(64) });
  assert.deepEqual(authorized, [lease]);
  assert.deepEqual(reloads, [7]);
});

test('browser ingress loss during the final tab read prevents reload synchronously', async () => {
  const finalRead = deferred(); const lease = {}; const reloads = []; let current = true; let reads = 0;
  const browserProxy = { ready: Promise.resolve(), view: () => ({}), prepareRequest: async request => ({ request, lease }), authorizeReload: async () => true, isCurrent: () => current };
  const controller = createController({ browserProxy, now: () => NOW, loadSession: async () => null, loadAutomatic: async () => true, saveSession: async () => {}, saveAutomatic: async () => {}, nativeMessage: async message => repaired(message.id), readTab: async () => ++reads === 1 ? { url: URL, status: 'complete' } : finalRead.promise, reloadTab: async id => { reloads.push(id); }, paint: async () => {} });
  await controller.ready;
  await controller.dispatch({ type: 'navigate', tabId: 7, requestId: 'one', method: 'GET', frameId: 0, resourceType: 'main_frame', url: URL });
  await controller.dispatch({ type: 'failed', tabId: 7, requestId: 'one', method: 'GET', frameId: 0, resourceType: 'main_frame', url: URL, error: 'timeout' });
  await turns();
  current = false;
  finalRead.resolve({ url: URL, status: 'complete' });
  await turns();
  assert.deepEqual(reloads, []);
});

test('explicit verified ingress activation only reopens definite disconnected refusals', () => {
  const probing = failed(navigate(initialState()));
  const id = probing.effects[0].id;
  const refused = reduce(probing.state, { type: 'native_reply', id, reply: { version: 1, id, ok: false, status: 'disconnected' }, now: NOW + 2 }).state;
  const ready = reduce(refused, { type: 'browser_ingress_activated', now: NOW + 3 });
  assert.equal(publicView(ready.state, 7).canRepair, true);
  assert.deepEqual(ready.effects, []);
  const uncertain = reduce(probing.state, { type: 'native_failed', id, now: NOW + 2 }).state;
  assert.equal(publicView(reduce(uncertain, { type: 'browser_ingress_activated', now: NOW + 3 }).state, 7).canRepair, false);
});

test('expired browser ingress preparation cannot start a late native repair', async () => {
  const pending = deferred(); const lease = {}; const messages = []; let now = NOW;
  const browserProxy = { ready: Promise.resolve(), view: () => ({}), prepareRequest: request => pending.promise.then(() => ({ request, lease })), isCurrent: () => true };
  const controller = createController({ browserProxy, now: () => now, loadSession: async () => null, loadAutomatic: async () => true, saveSession: async () => {}, saveAutomatic: async () => {}, nativeMessage: async message => { messages.push(message); return repaired(message.id); }, readTab: async () => ({ url: URL, status: 'complete' }), reloadTab: async () => {}, paint: async () => {} });
  await controller.ready;
  await controller.dispatch({ type: 'navigate', tabId: 7, requestId: 'one', method: 'GET', frameId: 0, resourceType: 'main_frame', url: URL });
  await controller.dispatch({ type: 'failed', tabId: 7, requestId: 'one', method: 'GET', frameId: 0, resourceType: 'main_frame', url: URL, error: 'timeout' });
  await turns();
  now += 60_000;
  pending.resolve();
  await turns();
  assert.deepEqual(messages, []);
  assert.equal(controller.view(7).status, 'interrupted');
});
