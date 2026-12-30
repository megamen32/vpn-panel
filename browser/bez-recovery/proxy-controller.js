import { descriptorFromStatus, initialProxyState, ownedProxyMatches, proxySetting, proxyView, recognizedOwnSetting, reduceProxy, sameDescriptor } from './proxy-core.js';

/** Serialized effects around the pure policy. Settings are never taken over at startup. */
export function createProxyController(io) {
  let state = initialProxyState();
  let storageHealthy = true;
  let sequence = 0;
  const instance = {};
  const publish = next => {
    const invalidated = next.generation !== state.generation;
    state = next;
    if (invalidated) { try { io.onInvalidated?.(next.status); } catch { /* Authority was already revoked. */ } }
  };
  const revoke = () => publish(reduceProxy(state, { type: 'unavailable' }));
  /**
   * Bad news from outside: the client did not answer, or a proxy failed. It says
   * something about our own setting only while that setting is on. Otherwise
   * Chrome follows the system, and there is nothing here to lose.
   */
  const unavailable = () => { if (state.enabled) revoke(); };
  const ready = (async () => {
    const enabled = await io.loadEnabled();
    // An explicit gesture received during storage loading takes precedence.
    if (state.generation === 0 && enabled === true) publish(reduceProxy(state, { type: 'intent', enabled: true }));
    await observe();
  })().catch(() => { storageHealthy = false; revoke(); });
  let queue = ready;

  function serial(action) {
    const task = queue.then(action);
    queue = task.then(() => undefined, () => undefined);
    return task;
  }

  async function descriptor() {
    const id = `ingress-${io.now().toString(36)}-${++sequence}`;
    try {
      const reply = await io.nativeMessage({ version: 1, id, op: 'status' });
      // Busy with a route change, perhaps our own: nothing new is known.
      if (reply?.status === 'busy' && reply.id === id) return state.descriptor;
      return descriptorFromStatus(reply, id);
    } catch { return null; }
  }

  async function observe() {
    const generation = state.generation;
    const native = state.enabled ? await descriptor() : null;
    let setting = null;
    try { setting = await io.getSetting({ incognito: false }); } catch { /* No readback means no readiness. */ }
    if (generation !== state.generation) return false;
    if (!setting) { revoke(); return false; }
    publish(reduceProxy(state, { type: 'observed', descriptor: native, setting }));
    return true;
  }

  function lease() {
    return { instance, generation: state.generation, mode: state.enabled ? 'browser' : 'system', ...(state.enabled ? { port: state.descriptor.port, revision: state.descriptor.revision } : {}) };
  }

  function isCurrent(value) {
    if (!storageHealthy || !value || value.instance !== instance || value.generation !== state.generation) return false;
    if (value.mode === 'system') return !state.enabled && state.status === 'off';
    return value.mode === 'browser' && state.enabled && state.status === 'ready' && sameDescriptor(value, state.descriptor);
  }

  function setEnabled(enabled) {
    publish(reduceProxy(state, { type: 'intent', enabled }));
    const generation = state.generation;
    return serial(async () => {
      let saved = true;
      try { await io.saveEnabled(enabled === true); storageHealthy = true; }
      catch { saved = false; storageHealthy = false; }
      if (enabled !== true) {
        // Chrome clears only this extension's slot, even under a higher-precedence owner.
        // Do this even if saving Off failed; startup never reapplies a remembered setting.
        try { await io.clearSetting({ scope: 'regular_only' }); }
        catch { revoke(); return proxyView(state, storageHealthy); }
        if (generation === state.generation) await observe();
        return proxyView(state, storageHealthy);
      }
      if (!saved || generation !== state.generation) { if (!saved) revoke(); return proxyView(state, storageHealthy); }
      const native = await descriptor();
      let setting = null;
      try { setting = await io.getSetting({ incognito: false }); } catch { /* Unavailable. */ }
      if (generation !== state.generation) return proxyView(state, storageHealthy);
      if (!native || !setting) { revoke(); return proxyView(state, storageHealthy); }
      if (setting.levelOfControl !== 'controllable_by_this_extension' && !recognizedOwnSetting(setting)) {
        publish(reduceProxy(state, { type: 'observed', descriptor: native, setting }));
        return proxyView(state, storageHealthy);
      }
      publish(reduceProxy(state, { type: 'expected', descriptor: native }));
      try {
        if (!ownedProxyMatches(setting, native)) await io.setSetting({ scope: 'regular_only', value: proxySetting(native) });
        if (generation === state.generation) await observe();
      } catch { revoke(); }
      return proxyView(state, storageHealthy);
    });
  }

  function changed(details) {
    // Our own matching set event has no previous authority to revoke. Every
    // different owner/value invalidates leases synchronously, before any await.
    if (!state.enabled || !ownedProxyMatches(details, state.descriptor)) publish(reduceProxy(state, { type: 'invalidate' }));
    return serial(async () => { await observe(); return proxyView(state, storageHealthy); });
  }

  return {
    ready,
    view: () => proxyView(state, storageHealthy),
    setEnabled,
    reconcile: () => serial(async () => { await observe(); return proxyView(state, storageHealthy); }),
    changed,
    unavailable,
    isCurrent,
    prepareRequest: request => serial(async () => {
      await observe();
      if (!storageHealthy || (state.enabled ? state.status !== 'ready' : state.status !== 'off')) throw new Error('browser_proxy_unavailable');
      const { browserIngress: _discarded, ...plain } = request;
      return { request: state.enabled ? { ...plain, browserIngress: { port: state.descriptor.port, revision: state.descriptor.revision } } : plain, lease: lease() };
    }),
    authorizeReload: value => serial(async () => {
      if (!isCurrent(value)) return false;
      await observe();
      return isCurrent(value);
    }),
  };
}
