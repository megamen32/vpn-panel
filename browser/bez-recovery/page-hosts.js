/**
 * The names a page takes its parts from. Nothing is collected before the person
 * asks, and nothing outlives the window. Every effect is injected.
 */
import { addSeen } from './page-hosts-core.js';

const SETTLE_MS = 400;

export function createPageHosts(io) {
  let state = { open: false, pageHost: null, seen: {}, routes: {}, status: 'ready', busy: false, changed: false, choice: undefined, last: null };
  let stop = null;
  let timer = null;
  const set = patch => { state = { ...state, ...patch }; io.show(state); };

  async function readRoutes() {
    timer = null;
    const hosts = Object.keys(state.seen).filter(host => !state.routes[host]);
    if (!hosts.length || state.busy) return set({});
    const { status, sites } = await io.ask(hosts);
    set({ status, routes: { ...state.routes, ...index(sites) } });
  }
  const index = sites => Object.fromEntries((sites ?? []).map(site => [site.host, site]));
  function see(url, outcome) {
    const seen = addSeen(state.seen, state.pageHost, url, outcome);
    if (seen === state.seen) return;
    state = { ...state, seen };
    timer ??= io.schedule(() => { void readRoutes(); }, SETTLE_MS);
  }

  return {
    async open() {
      if (state.open) return;
      set({ open: true });
      stop = io.listen(see);
      for (const url of await io.loaded()) see(url, 'seen');
      if (timer === null) await readRoutes();
    },
    async reload() {
      set({ seen: {}, changed: false, last: null, choice: undefined });
      await io.reload();
    },
    async choose(hosts, choice) {
      if (state.busy) return;
      set({ busy: true });
      const { status, sites } = await io.ask(hosts, choice);
      state = { ...state, busy: false };
      set({ status, choice, last: sites, changed: state.changed || status === 'ready', routes: { ...state.routes, ...index(sites) } });
      // Names seen while the client was working have no route yet.
      await readRoutes();
    },
    /** The site itself was changed in its card, and its page opens anew. */
    forget(pageHost) { set({ pageHost, seen: {}, routes: {}, changed: false, last: null, choice: undefined }); },
    close() { stop?.(); if (timer !== null) io.cancel(timer); },
  };
}
