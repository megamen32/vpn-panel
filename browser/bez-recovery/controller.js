import { initialState, mayReload, mayStartNative, publicView, reduce, restoreState, validateStatusReply } from './core.js';

/** Effect interpreter. Tests supply every dependency; the reducer owns policy. */
export function createController(io) {
  let state = initialState();
  let statusSequence = 0;
  let storageHealthy = true;
  const browserProxy = io.browserProxy;
  const leases = new Map();
  const paint = () => Promise.resolve(io.paint(state)).catch(() => {});
  const ready = (async () => {
    const [saved, automatic] = await Promise.all([io.loadSession(), io.loadAutomatic()]);
    if (browserProxy) await browserProxy.ready;
    state = restoreState(saved, io.now());
    if (typeof automatic === 'boolean') state.automatic = automatic;
    await io.saveSession(state);
    await paint();
  })().catch(() => {
    storageHealthy = false;
    state = initialState(false);
  });
  let queue = ready;

  function dispatch(input) {
    const task = queue.then(async () => {
      const event = { ...input, now: io.now() };
      const result = reduce(state, event);
      try {
        if (event.type === 'set_automatic') await io.saveAutomatic(result.state.automatic);
        // Record attempts before any external side effect, including a reload.
        await io.saveSession(result.state);
        state = result.state;
        storageHealthy = true;
      } catch {
        // Drop in-flight jobs in memory, too, so late replies cannot bypass a
        // failed session write. Do not retry an uncertain side effect.
        state = restoreState(result.state, io.now());
        storageHealthy = false;
        return { ok: false, error: 'storage_unavailable' };
      }
      void paint();
      for (const effect of result.effects) void run(effect).catch(() => {});
      return { ok: true };
    });
    queue = task.then(() => undefined, () => undefined);
    return task;
  }

  async function run(effect) {
    if (effect.type === 'native') {
      let prepared = { request: effect.request, lease: null };
      if (browserProxy) {
        try { prepared = await browserProxy.prepareRequest(effect.request); }
        catch { await dispatch({ type: 'native_failed', id: effect.id, status: 'browser_proxy_unavailable' }); return; }
      }
      await queue;
      if (!storageHealthy || !mayStartNative(state, effect, io.now()) || (browserProxy && !browserProxy.isCurrent(prepared.lease))) {
        await dispatch({ type: 'native_cancelled', id: effect.id });
        return;
      }
      if (browserProxy) {
        leases.set(effect.id, prepared.lease);
        if (leases.size > 64) leases.delete(leases.keys().next().value);
      }
      try {
        const reply = await io.nativeMessage(prepared.request);
        if (browserProxy && !browserProxy.isCurrent(prepared.lease)) {
          await dispatch({ type: 'native_failed', id: effect.id, status: 'browser_proxy_changed' });
          return;
        }
        await dispatch({ type: 'native_reply', id: effect.id, reply });
        if (browserProxy && (reply?.version !== 1 || reply?.id !== effect.id || reply?.status === 'disconnected')) browserProxy.unavailable();
      } catch {
        browserProxy?.unavailable();
        await dispatch({ type: 'native_failed', id: effect.id });
      }
    } else if (effect.type === 'check_tab') {
      let observed = null;
      try { observed = await io.readTab(effect.tabId); } catch { /* Closed tab. */ }
      await dispatch({ ...effect, type: 'tab_checked', observed });
    } else if (effect.type === 'reload') {
      const lease = leases.get(effect.jobId);
      if (browserProxy && !await browserProxy.authorizeReload(lease)) {
        await dispatch({ ...effect, type: 'reload_ingress_lost' });
        return;
      }
      let observed = null;
      try { observed = await io.readTab(effect.tabId); } catch { /* Closed tab. */ }
      // Process queued navigation/toggle/close events before the final guard.
      await queue;
      if (!storageHealthy || !mayReload(state, effect, observed, io.now())) {
        await dispatch({ ...effect, type: 'reload_cancelled' });
        return;
      }
      if (browserProxy && !browserProxy.isCurrent(lease)) {
        await dispatch({ ...effect, type: 'reload_ingress_lost' });
        return;
      }
      try {
        // No await separates the final state guard and the browser invocation.
        await io.reloadTab(effect.tabId);
      } catch {
        await dispatch({ ...effect, type: 'reload_failed' });
      }
    }
  }

  async function refreshConnection() {
    await ready;
    const id = `status-${io.now().toString(36)}-${++statusSequence}`;
    let connection = null;
    let prepared = { request: { version: 1, id, op: 'status' }, lease: null };
    try { if (browserProxy) prepared = await browserProxy.prepareRequest(prepared.request); }
    catch { await dispatch({ type: 'connection', connection: null }); return; }
    try {
      const reply = await io.nativeMessage(prepared.request);
      // The client is changing a route, often for the very page being repaired.
      if (reply?.status === 'busy' && reply.id === id) return;
      connection = validateStatusReply(reply, id);
      if (browserProxy && !browserProxy.isCurrent(prepared.lease)) connection = null;
      if (!connection || (prepared.lease?.mode === 'browser' && connection.status !== 'ready')) browserProxy?.unavailable();
    } catch { browserProxy?.unavailable(); }
    await dispatch({ type: 'connection', connection });
  }

  return {
    ready,
    dispatch,
    refreshConnection,
    async setBrowserProxyEnabled(value) {
      await ready;
      if (!browserProxy) return;
      await browserProxy.setEnabled(value);
      await refreshConnection();
      if (value === true && browserProxy.view().active && state.connection.status === 'ready') await dispatch({ type: 'browser_ingress_activated' });
    },
    view(tabId) {
      const view = { ...publicView(state, tabId), ...(browserProxy ? { browserProxy: browserProxy.view() } : {}) };
      return storageHealthy ? view : { ...view, status: 'storage_unavailable', canRepair: false };
    },
  };
}
