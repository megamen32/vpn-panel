import { createController } from './controller.js';
import { createNativeTransport } from './native-transport.js';
import { createProxyController } from './proxy-controller.js';

const HOST = 'com.bezrabotnyi.bez.recovery';
const SESSION_KEY = 'bezRecoverySessionV1';
const AUTOMATIC_KEY = 'bezRecoveryAutomatic';
const BROWSER_PROXY_KEY = 'bezBrowserProxyEnabledV1';
const paintedTabs = new Set();

const nativeMessage = createNativeTransport({
  connect: () => chrome.runtime.connectNative(HOST),
  schedule: (callback, delay) => setTimeout(callback, delay),
  cancel: timer => clearTimeout(timer),
  consumeError: () => { void chrome.runtime.lastError; },
  onStale: id => dispatch({ type: 'native_pending', id }),
});

async function paint(state) {
  const current = new Set(Object.keys(state.tabs).map(Number));
  const updates = [];
  for (const tabId of new Set([...paintedTabs, ...current])) {
    const status = state.tabs[tabId]?.status;
    const text = ['probing', 'checking'].includes(status) ? '…' : status === 'recovered' ? '✓' : status && !['loading', 'loaded', 'retrying'].includes(status) ? '!' : '';
    updates.push(chrome.action.setBadgeText({ tabId, text }).catch(() => {}));
    if (text) updates.push(chrome.action.setBadgeBackgroundColor({ tabId, color: status === 'recovered' ? '#1b7560' : '#2d5ee8' }).catch(() => {}));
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
  paint,
});

const dispatch = event => { void controller.dispatch(event).catch(() => {}); };
const requestEvent = (type, details) => ({ type, tabId: details.tabId, requestId: details.requestId, method: details.method, frameId: details.frameId, resourceType: details.type, url: details.url, error: details.error });
const filter = { urls: ['https://*/*'], types: ['main_frame'] };

chrome.proxy.settings.onChange.addListener(details => { void browserProxy.changed(details).catch(() => browserProxy.unavailable()); });
chrome.proxy.onProxyError.addListener(() => browserProxy.unavailable());
chrome.runtime.onStartup.addListener(() => { void browserProxy.reconcile().catch(() => browserProxy.unavailable()); });

// Register listeners synchronously, before session storage finishes loading.
chrome.webRequest.onBeforeRequest.addListener(details => dispatch(requestEvent('navigate', details)), filter);
chrome.webRequest.onErrorOccurred.addListener(details => dispatch(requestEvent('failed', details)), filter);
chrome.webRequest.onCompleted.addListener(details => dispatch({ type: 'completed', tabId: details.tabId, requestId: details.requestId }), filter);
chrome.tabs.onRemoved.addListener(tabId => dispatch({ type: 'closed', tabId }));
chrome.tabs.onReplaced.addListener((_added, removed) => dispatch({ type: 'closed', tabId: removed }));
chrome.tabs.onUpdated.addListener((tabId, change) => {
  if (typeof change.url === 'string') dispatch({ type: 'tab_changed', tabId, url: change.url });
});

// webNavigation and webRequest ordering is unspecified. These events only
// invalidate a different target; webRequest alone establishes the GET method.
const changed = details => {
  if (details.frameId === 0) dispatch({ type: 'tab_changed', tabId: details.tabId, url: details.url });
};
chrome.webNavigation.onBeforeNavigate.addListener(changed);
chrome.webNavigation.onCommitted.addListener(changed);
const historyChanged = details => {
  if (details.frameId === 0) dispatch({ type: 'tab_changed', tabId: details.tabId, url: details.url, force: true });
};
chrome.webNavigation.onHistoryStateUpdated.addListener(historyChanged);
chrome.webNavigation.onReferenceFragmentUpdated.addListener(historyChanged);

chrome.runtime.onMessage.addListener((message, sender, respond) => {
  if (sender.id !== chrome.runtime.id || sender.url !== chrome.runtime.getURL('popup.html') || !message || typeof message !== 'object') return false;
  const tabId = Number.isSafeInteger(message.tabId) && message.tabId >= 0 ? message.tabId : -1;
  const run = async () => {
    await controller.ready;
    if (message.type === 'get_view') return controller.view(tabId);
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
