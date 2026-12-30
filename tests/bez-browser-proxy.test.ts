import assert from 'node:assert/strict';
import { test } from 'node:test';
import { BYPASS_LIST, validateBrowserProxy, proxySetting, ownedProxyMatches, initialProxyState, reduceProxy } from '../browser/bez-recovery/proxy-core.js';
import { createProxyController } from '../browser/bez-recovery/proxy-controller.js';
import { createController } from '../browser/bez-recovery/controller.js';

const DESCRIPTOR = { scheme: 'http', host: '127.0.0.1', port: 28100, revision: 'a'.repeat(64) };
const request = (id = 'repair-1') => ({ version: 1, id, op: 'repair', host: 'public.example.net', method: 'GET' });
const deferred = () => { let resolve: (value?: any) => void; const promise = new Promise<any>(done => { resolve = done; }); return { promise, resolve: resolve! }; };

function fixture(enabled = false) {
  let setting: any = { levelOfControl: 'controllable_by_this_extension', value: { mode: 'system' } };
  let native: any = DESCRIPTOR;
  const calls = { get: 0, set: [] as any[], clear: [] as any[], native: [] as any[], saved: [] as boolean[] };
  const io: any = {
    now: () => 1_800_000_000_000,
    loadEnabled: async () => enabled,
    saveEnabled: async (value: boolean) => { calls.saved.push(value); },
    getSetting: async () => { calls.get++; return structuredClone(setting); },
    setSetting: async (details: any) => { calls.set.push(structuredClone(details)); setting = { levelOfControl: 'controlled_by_this_extension', value: structuredClone(details.value) }; },
    clearSetting: async (details: any) => { calls.clear.push(details); if (setting.levelOfControl === 'controlled_by_this_extension') setting = { levelOfControl: 'controllable_by_this_extension', value: { mode: 'system' } }; },
    nativeMessage: async (message: any) => { calls.native.push(message); if (native instanceof Error) throw native; return { version: 1, id: message.id, ok: false, status: 'disconnected', enabled: true, connected: false, ...(native ? { browserProxy: native } : {}) }; },
    onInvalidated: () => {},
  };
  const controller = createProxyController(io);
  return { controller, calls, io, setting: () => setting, setSetting: (value: any) => { setting = value; }, native: (value: any) => { native = value; } };
}

test('only the exact native loopback HTTP descriptor is accepted', () => {
  assert.deepEqual(validateBrowserProxy(DESCRIPTOR), DESCRIPTOR);
  for (const change of [{ scheme: 'socks5' }, { host: 'localhost' }, { host: '127.0.0.2' }, { port: 80 }, { port: 65536 }, { port: 28100.5 }, { revision: 'A'.repeat(64) }, { revision: 'a'.repeat(63) }]) assert.equal(validateBrowserProxy({ ...DESCRIPTOR, ...change }), null);
});

test('proxy readback requires owned fixed settings and the complete canonical bypass list', () => {
  const expected = proxySetting(DESCRIPTOR);
  assert.equal(ownedProxyMatches({ levelOfControl: 'controlled_by_this_extension', value: expected }, DESCRIPTOR), true);
  assert.deepEqual(expected.rules.bypassList, BYPASS_LIST);
  const missingScheme = structuredClone(expected);
  delete missingScheme.rules.singleProxy.scheme;
  assert.equal(ownedProxyMatches({ levelOfControl: 'controlled_by_this_extension', value: missingScheme }, DESCRIPTOR), true);
  for (const value of [{ mode: 'direct' }, { ...expected, mode: 'pac_script' }, { ...expected, rules: { ...expected.rules, bypassList: [...BYPASS_LIST, '*'] } }, { ...expected, rules: { ...expected.rules, fallbackProxy: expected.rules.singleProxy } }]) assert.equal(ownedProxyMatches({ levelOfControl: 'controlled_by_this_extension', value }, DESCRIPTOR), false);
  assert.equal(ownedProxyMatches({ levelOfControl: 'controlled_by_other_extensions', value: expected }, DESCRIPTOR), false);
});

test('pure proxy state separates persisted intent from observed readiness', () => {
  const previous = initialProxyState();
  const enabled = reduceProxy(previous, { type: 'intent', enabled: true });
  assert.equal(previous.enabled, false);
  assert.equal(enabled.status, 'enabling');
  const ready = reduceProxy(enabled, { type: 'observed', descriptor: DESCRIPTOR, setting: { levelOfControl: 'controlled_by_this_extension', value: proxySetting(DESCRIPTOR) } });
  assert.equal(ready.status, 'ready');
  const lost = reduceProxy(ready, { type: 'unavailable' });
  assert.equal(lost.status, 'unavailable');
  assert.equal(lost.enabled, true);
  assert.ok(lost.generation > ready.generation);
});

test('startup never installs a setting, even with remembered opt-in', async () => {
  const f = fixture(true);
  await f.controller.ready;
  assert.equal(f.controller.view().active, false);
  assert.equal(f.calls.set.length, 0);
  assert.equal(f.calls.clear.length, 0);
});

test('explicit enable verifies regular-only readback and adds the exact ingress proof', async () => {
  const f = fixture();
  await f.controller.ready;
  assert.equal(f.controller.view().enabled, false);
  await f.controller.setEnabled(true);
  assert.equal(f.controller.view().active, true);
  assert.deepEqual(f.calls.set, [{ scope: 'regular_only', value: proxySetting(DESCRIPTOR) }]);
  const before = f.calls.get;
  const prepared = await f.controller.prepareRequest(request());
  assert.deepEqual(prepared.request.browserIngress, { port: 28100, revision: DESCRIPTOR.revision });
  assert.ok(f.calls.get > before);
  assert.equal(await f.controller.authorizeReload(prepared.lease), true);
  assert.equal(f.controller.isCurrent(prepared.lease), true);
});

test('foreign control prevents takeover but Off always clears this extension slot', async () => {
  const f = fixture();
  f.setSetting({ levelOfControl: 'controlled_by_other_extensions', value: { mode: 'pac_script', pacScript: { data: 'foreign' } } });
  await f.controller.ready;
  await f.controller.setEnabled(true);
  assert.equal(f.controller.view().status, 'blocked');
  assert.equal(f.calls.set.length, 0);
  await f.controller.setEnabled(false);
  assert.deepEqual(f.calls.clear, [{ scope: 'regular_only' }]);
  assert.equal(f.setting().value.pacScript.data, 'foreign');
});

test('native loss revokes ready leases without clearing the configured proxy', async () => {
  const f = fixture(); await f.controller.ready; await f.controller.setEnabled(true);
  const prepared = await f.controller.prepareRequest(request());
  f.native(new Error('offline'));
  assert.equal(await f.controller.authorizeReload(prepared.lease), false);
  assert.equal(f.controller.isCurrent(prepared.lease), false);
  assert.equal(f.controller.view().status, 'unavailable');
  assert.equal(f.calls.clear.length, 0);
  assert.equal(f.setting().value.mode, 'fixed_servers');
});

test('turning Off while enable waits for native cannot apply a late setting', async () => {
  const f = fixture(); await f.controller.ready;
  const waiting = deferred(); const entered = deferred();
  f.io.nativeMessage = async (message: any) => { entered.resolve(); await waiting.promise; return { version: 1, id: message.id, ok: false, status: 'disconnected', enabled: true, connected: false, browserProxy: DESCRIPTOR }; };
  const enabling = f.controller.setEnabled(true);
  await entered.promise;
  const disabling = f.controller.setEnabled(false);
  waiting.resolve();
  await Promise.all([enabling, disabling]);
  assert.equal(f.calls.set.length, 0);
  assert.equal(f.calls.clear.length, 1);
  assert.equal(f.controller.view().active, false);
});

test('settings changes invalidate an in-flight lease before asynchronous reconciliation', async () => {
  const f = fixture(); await f.controller.ready; await f.controller.setEnabled(true);
  const prepared = await f.controller.prepareRequest(request());
  const foreign = { levelOfControl: 'controlled_by_other_extensions', value: { mode: 'direct' } };
  f.setSetting(foreign);
  const changed = f.controller.changed(foreign);
  assert.equal(f.controller.isCurrent(prepared.lease), false);
  await changed;
  assert.equal(f.controller.view().status, 'blocked');
  assert.equal(f.calls.clear.length, 0);
});

test('a set operation without exact readback never claims active ingress', async () => {
  const f = fixture(); await f.controller.ready;
  f.io.setSetting = async (details: any) => { f.calls.set.push(details); };
  await f.controller.setEnabled(true);
  assert.equal(f.controller.view().active, false);
  await assert.rejects(() => f.controller.prepareRequest(request()), /browser_proxy/);
});

test('Off clears even if persisting intent fails, and does not restore foreign values', async () => {
  const f = fixture(); await f.controller.ready; await f.controller.setEnabled(true);
  f.io.saveEnabled = async () => { throw new Error('disk'); };
  await f.controller.setEnabled(false);
  assert.equal(f.calls.clear.length, 1);
  assert.equal(f.controller.view().active, false);
});

test('disabled browser ingress preserves the old native request envelope', async () => {
  const f = fixture(); await f.controller.ready;
  const prepared = await f.controller.prepareRequest(request());
  assert.deepEqual(prepared.request, request());
  assert.equal(await f.controller.authorizeReload(prepared.lease), true);
});

/** The page fails while the client misbehaves; Chrome follows the system. */
async function failedPage(during: (own: any) => Promise<void> | void, answer: (message: any) => any) {
  const own = fixture();
  let controller: any;
  own.io.onInvalidated = (status: string) => { void controller?.dispatch({ type: 'browser_ingress_changed', status: status === 'unavailable' ? 'browser_proxy_unavailable' : 'browser_proxy_changed' }); };
  controller = createController({
    browserProxy: own.controller, now: () => 1_800_000_000_000, loadSession: async () => null, loadAutomatic: async () => true,
    saveSession: async () => {}, saveAutomatic: async () => {}, readTab: async () => null, reloadTab: async () => {}, paint: async () => {},
    nativeMessage: async (message: any) => { if (message.op === 'repair') await during({ ...own, controller, proxy: own.controller }); return answer(message); },
  });
  await controller.ready;
  const page = { tabId: 7, requestId: 'r', method: 'GET', frameId: 0, resourceType: 'main_frame', url: 'https://a.org/' };
  await controller.dispatch({ type: 'navigate', ...page });
  await controller.dispatch({ type: 'failed', ...page, error: 'net::ERR_CONNECTION_CLOSED' });
  await new Promise(resolve => setTimeout(resolve, 30));
  return controller.view(7);
}

test('without an own proxy setting trouble is never called a lost link of Chrome', async () => {
  const refused = (message: any) => ({ version: 1, id: message.id, ok: false, status: 'disabled', enabled: true, connected: true });
  // A proxy of the system fails, or the client dies: the setting that is off cannot be lost.
  assert.equal((await failedPage(({ proxy }) => { proxy.unavailable(); }, refused)).status, 'disabled');
  assert.equal((await failedPage(() => {}, () => { throw new Error('gone'); })).status, 'native_unavailable');
});

test('opening the window while the client is busy does not stop its test of the page', async () => {
  const busy = (message: any) => ({ version: 1, id: message.id, ok: false, status: message.op === 'status' ? 'busy' : 'proxy_failed' });
  const view = await failedPage(({ controller }) => controller.refreshConnection(), busy);
  assert.equal(view.status, 'proxy_failed');
});

test('a busy client does not take the own proxy setting for lost', async () => {
  const f = fixture(); await f.controller.ready; await f.controller.setEnabled(true);
  const prepared = await f.controller.prepareRequest(request());
  f.io.nativeMessage = async (message: any) => ({ version: 1, id: message.id, ok: false, status: 'busy' });
  await f.controller.reconcile();
  assert.equal(f.controller.isCurrent(prepared.lease), true);
});
