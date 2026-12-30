import { createController } from './controller.js';
import { createNativeTransport } from './native-transport.js';
import { createPresence } from './presence.js';
import { createProxyController } from './proxy-controller.js';
import { createSiteController } from './site-controller.js';
import { siteHost } from './site-core.js';
import { createStallWatch } from './stall-watch.js';

const HOST = 'com.bezrabotnyi.bez.recovery';
const voiceScripts = ['voice-content','voice'].map((id, i) => ({
  id, matches:['https://claude.ai/*'], js:[`${id}.js`], runAt:'document_start', world:i ? 'MAIN' : 'ISOLATED',
}));
let activeVoice;
async function setVoice(enabled) {
  if (enabled) await chrome.scripting.registerContentScripts(voiceScripts);
  else {
    await chrome.scripting.unregisterContentScripts({ids:voiceScripts.map(s => s.id)});
    activeVoice?.();
  }
  return true;
}

chrome.runtime.onConnect.addListener(port => {
  const s = port.sender;
  if (port.name !== 'voice' || s.id !== chrome.runtime.id || s.frameId !== 0 || !s.tab || s.origin !== 'https://claude.ai') return;
  let closed = false, native, ready = false;
  let renewal;
  const close = () => { closed = true; clearInterval(renewal); if (ready) native.disconnect(); };
  port.onDisconnect.addListener(close);
  port.onMessage.addListener(async voice => {
    if (native || !(await chrome.scripting.getRegisteredContentScripts({ids:['voice']})).length || closed || native) return;
    activeVoice?.();
    activeVoice = close;
    native = chrome.runtime.connectNative(HOST);
    const {ips} = voice;
    let pending = voice, deadline;
    const send = () => {
      if (!closed) native.postMessage({version:1, op:'voice', id:crypto.randomUUID(), voice:pending});
    };
    const start = () => { deadline = Date.now() + 1800; send(); };
    renewal = setInterval(start, 40000);
    native.onMessage.addListener(reply => {
      ready = true;
      if (!closed && reply.status === 'busy' && Date.now() < deadline) {
        setTimeout(send, 150);
        return;
      }
      pending = {ips};
      if (reply.status === 'unsupported') console.warn('Claude Voice: update Bez and its privileged helper, then re-enable Smart DNS.');
      if (closed || !reply.ok) close();
    });
    native.onDisconnect.addListener(() => { closed = true; clearInterval(renewal); void chrome.runtime.lastError; port.disconnect(); });
    start();
  });
});
const SESSION_KEY = 'bezRecoverySessionV1';
const AUTOMATIC_KEY = 'bezRecoveryAutomatic';
const BROWSER_PROXY_KEY = 'bezBrowserProxyEnabledV1';
const HELLO_KEY = 'bezHelloAtV1';
const ATTEMPTED_KEY = 'bezAttemptedVersionV1';
const OFFERS_KEY = 'bezOffersV1';
const DECLINED_KEY = 'bezOfferDeclinedV1';
const paintedTabs = new Set();
let repairs = {};

const nativeMessage = createNativeTransport({
  connect: () => chrome.runtime.connectNative(HOST),
  schedule: (callback, delay) => setTimeout(callback, delay),
  cancel: timer => clearTimeout(timer),
  consumeError: () => { void chrome.runtime.lastError; },
  onStale: id => dispatch({ type: 'native_pending', id }),
});

const hello = createPresence({
  now: () => Date.now(),
  version: chrome.runtime.getManifest().version,
  hasSiteAccess: () => chrome.permissions.contains({ origins: ['https://*/*'] }),
  loadLast: async () => (await chrome.storage.local.get(HELLO_KEY))[HELLO_KEY],
  saveLast: at => chrome.storage.local.set({ [HELLO_KEY]: at }),
  loadAttempted: async () => (await chrome.storage.local.get(ATTEMPTED_KEY))[ATTEMPTED_KEY],
  saveAttempted: version => chrome.storage.local.set({ [ATTEMPTED_KEY]: version }),
  nativeMessage,
  reload: () => chrome.runtime.reload(),
});

/** The news of a failed page first, then the number of silent names. */
async function paint() {
  const offers = stalls.offers();
  const current = new Set([...Object.keys(repairs), ...Object.keys(offers)].map(Number));
  const updates = [];
  for (const tabId of new Set([...paintedTabs, ...current])) {
    const status = repairs[tabId]?.status;
    const text = ['probing', 'checking'].includes(status) ? '…' : status === 'recovered' ? '✓' : status && !['loading', 'loaded', 'retrying'].includes(status) ? '!' : offers[tabId] ? String(offers[tabId].hosts.length) : '';
    updates.push(chrome.action.setBadgeText({ tabId, text }).catch(() => {}));
    if (text) updates.push(chrome.action.setBadgeBackgroundColor({ tabId, color: status === 'recovered' ? '#1b7560' : '#6a54c9' }).catch(() => {}));
  }
  paintedTabs.clear();
  for (const tabId of current) paintedTabs.add(tabId);
  await Promise.all(updates);
}

const browserProxy = createProxyController({
  now: () => Date.now(),
  loadEnabled: async () => (await chrome.storage.local.get(BROWSER_PROXY_KEY))[BROWSER_PROXY_KEY] === true,
  saveEnabled: enabled => chrome.storage.local.set({ [BROWSER_PROXY_KEY]: enabled }),
  getSetting: details => chrome.proxy.settings.get(details),
  setSetting: details => chrome.proxy.settings.set(details),
  clearSetting: details => chrome.proxy.settings.clear(details),
  nativeMessage,
  onInvalidated: status => dispatch({ type: 'browser_ingress_changed', status: status === 'unavailable' ? 'browser_proxy_unavailable' : 'browser_proxy_changed' }),
});

const controller = createController({
  browserProxy,
  now: () => Date.now(),
  loadSession: async () => (await chrome.storage.session.get(SESSION_KEY))[SESSION_KEY],
  loadAutomatic: async () => (await chrome.storage.local.get(AUTOMATIC_KEY))[AUTOMATIC_KEY],
  saveSession: state => chrome.storage.session.set({ [SESSION_KEY]: state }),
  saveAutomatic: value => chrome.storage.local.set({ [AUTOMATIC_KEY]: value }),
  nativeMessage,
  readTab: tabId => chrome.tabs.get(tabId),
  reloadTab: tabId => chrome.tabs.reload(tabId),
  paint: state => { repairs = state.tabs; return paint(); },
});

const site = createSiteController({
  now: () => Date.now(),
  nativeMessage,
  readTab: tabId => chrome.tabs.get(tabId),
  reloadTab: tabId => chrome.tabs.reload(tabId),
  wait: delay => new Promise(resolve => setTimeout(resolve, delay)),
});

const stalls = createStallWatch({
  now: () => Date.now(),
  nativeMessage,
  sites: (hosts, choice) => site.many(hosts, choice),
  loadOffers: async () => (await chrome.storage.session.get(OFFERS_KEY))[OFFERS_KEY],
  saveOffers: offers => chrome.storage.session.set({ [OFFERS_KEY]: offers }),
  loadDeclined: async () => (await chrome.storage.local.get(DECLINED_KEY))[DECLINED_KEY],
  saveDeclined: hosts => chrome.storage.local.set({ [DECLINED_KEY]: hosts }),
  show: paint,
  // The person may have gone elsewhere while the client was working.
  reloadTab: async (tabId, page) => { if (siteHost((await chrome.tabs.get(tabId)).url) === page) await chrome.tabs.reload(tabId); },
  schedule: (callback, delay) => setTimeout(callback, delay),
  cancel: id => clearTimeout(id),
  listen,
});

/** Only while some page loads: otherwise every request would wake the worker. */
function listen(see) {
  const all = { urls: ['https://*/*'] };
  const on = type => ({ tabId, requestId, url, error }) => see({ type, tabId, requestId, url, error });
  const heard = [[chrome.webRequest.onBeforeRequest, on('sent')], [chrome.webRequest.onResponseStarted, on('answered')], [chrome.webRequest.onErrorOccurred, on('failed')]];
  for (const [event, listener] of heard) event.addListener(listener, all);
  return () => { for (const [event, listener] of heard) event.removeListener(listener); };
}

const dispatch = event => { void controller.dispatch(event).catch(() => {}); };
const requestEvent = (type, details) => ({ type, tabId: details.tabId, requestId: details.requestId, method: details.method, frameId: details.frameId, resourceType: details.type, url: details.url, error: details.error });
const filter = { urls: ['https://*/*'], types: ['main_frame'] };

chrome.proxy.settings.onChange.addListener(details => { void browserProxy.changed(details).catch(() => browserProxy.unavailable()); });
chrome.proxy.onProxyError.addListener(() => browserProxy.unavailable());
chrome.runtime.onInstalled.addListener(() => { void hello(true); });
chrome.runtime.onStartup.addListener(() => { void hello(true); });
chrome.permissions.onAdded.addListener(() => { void hello(true); });
chrome.permissions.onRemoved.addListener(() => { void hello(true); });
chrome.runtime.onStartup.addListener(() => { void browserProxy.reconcile().catch(() => browserProxy.unavailable()); });

// Register listeners synchronously, before session storage finishes loading.
chrome.webRequest.onBeforeRequest.addListener(details => { stalls.open(details.tabId, details.url); dispatch(requestEvent('navigate', details)); }, filter);
chrome.webRequest.onErrorOccurred.addListener(details => dispatch(requestEvent('failed', details)), filter);
chrome.webRequest.onCompleted.addListener(details => { stalls.loaded(details.tabId); dispatch({ type: 'completed', tabId: details.tabId, requestId: details.requestId }); }, filter);
chrome.tabs.onRemoved.addListener(tabId => { stalls.close(tabId); dispatch({ type: 'closed', tabId }); });
chrome.tabs.onReplaced.addListener((_added, removed) => { stalls.close(removed); dispatch({ type: 'closed', tabId: removed }); });
chrome.tabs.onUpdated.addListener((tabId, change) => {
  if (typeof change.url === 'string') dispatch({ type: 'tab_changed', tabId, url: change.url });
});

// webNavigation and webRequest ordering is unspecified. These events only
// invalidate a different target; webRequest alone establishes the GET method.
const changed = details => {
  if (details.frameId !== 0) return;
  // The requests above are https only: elsewhere the old offer has no page.
  if (!/^https:/u.test(details.url)) stalls.close(details.tabId);
  dispatch({ type: 'tab_changed', tabId: details.tabId, url: details.url });
};
chrome.webNavigation.onBeforeNavigate.addListener(changed);
chrome.webNavigation.onCommitted.addListener(details => {
  changed(details);
  // Not at the start of the worker: open pages can keep it alive for days.
  if (details.frameId === 0) void hello();
});
const historyChanged = details => {
  if (details.frameId === 0) dispatch({ type: 'tab_changed', tabId: details.tabId, url: details.url, force: true });
};
chrome.webNavigation.onHistoryStateUpdated.addListener(details => {
  if (details.frameId === 0) stalls.open(details.tabId, details.url, true);
  historyChanged(details);
});
chrome.webNavigation.onReferenceFragmentUpdated.addListener(historyChanged);

chrome.runtime.onMessage.addListener((message, sender, respond) => {
  if (sender.id !== chrome.runtime.id || sender.url !== chrome.runtime.getURL('popup.html') || !message || typeof message !== 'object') return false;
  const tabId = Number.isSafeInteger(message.tabId) && message.tabId >= 0 ? message.tabId : -1;
  const run = async () => {
    if (message.type === 'set_voice' && typeof message.enabled === 'boolean') return setVoice(message.enabled).catch(() => false);
    if (message.type === 'get_site') return site.inspect(tabId);
    if (message.type === 'choose_site') {
      const answer = await site.choose(tabId, message.host, message.choice);
      if (answer.status === 'ready') await stalls.settled([message.host]);
      return answer;
    }
    if (message.type === 'get_hosts') return site.many(message.hosts);
    if (message.type === 'choose_hosts') {
      const answer = await site.many(message.hosts, message.choice);
      if (answer.status === 'ready') await stalls.settled(message.hosts);
      return answer;
    }
    if (message.type === 'get_offer') return stalls.view(tabId);
    if (message.type === 'accept_offer') return stalls.accept(tabId, Array.isArray(message.hosts) ? message.hosts : []);
    if (message.type === 'decline_offer') return stalls.decline(tabId, Array.isArray(message.hosts) ? message.hosts : []);
    await controller.ready;
    if (message.type === 'get_view') return controller.view(tabId);
    if (message.type === 'connection') void hello(true);
    if (message.type === 'set_automatic' && typeof message.value === 'boolean') await controller.dispatch({ type: 'set_automatic', value: message.value });
    else if (message.type === 'set_browser_proxy' && typeof message.value === 'boolean') await controller.setBrowserProxyEnabled(message.value);
    else if (message.type === 'repair_tab' && tabId >= 0) await controller.dispatch({ type: 'manual', tabId });
    else if (message.type === 'connection') await controller.refreshConnection();
    else return { error: 'invalid_request' };
    return controller.view(tabId);
  };
  void run().then(respond, () => respond({ error: 'unavailable' }));
  return true;
});
