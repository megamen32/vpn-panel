/**
 * Notices the names that leave a page waiting and keeps an offer for its tab.
 * A page is watched only while it loads; every effect is injected.
 */
import {
  STALL, addVerdicts, decline, movable, openPage, readDeclined, readOffered, readOffers, seeRequest, silentNames, sortNames, stalledRequest,
} from './stall-core.js';
import { siteHost } from './site-core.js';

export function createStallWatch(io) {
  const pages = new Map();
  let offers = {};
  let declined = [];
  let verdicts = {};
  let asking = false;
  let sequence = 0;
  let stop = null;
  let timer = null;
  const ready = (async () => {
    // A page may have opened before the storage has answered.
    offers = { ...readOffers(await io.loadOffers()), ...offers };
    declined = readDeclined(await io.loadDeclined());
  })().catch(() => {});

  async function setOffer(tabId, page, hosts) {
    const { [tabId]: before, ...rest } = offers;
    if (!before && !hosts.length) return;
    if (before && before.page === page && before.hosts.join() === hosts.join()) return;
    offers = hosts.length ? { ...rest, [tabId]: { page, hosts } } : rest;
    await Promise.all([io.saveOffers(offers), io.show(offers)]).catch(() => {});
  }

  async function look() {
    await ready;
    const now = io.now();
    for (const [tabId, page] of pages) {
      const { offer, ask } = sortNames(silentNames(page, now), verdicts, declined, now);
      if (offer.length) await setOffer(tabId, page.page, [...new Set([...offers[tabId]?.hosts ?? [], ...offer])].sort());
      if (ask.length && !asking) void question(ask);
      // A page waits for the verdict on its names, and only then is let go.
      if (now - page.since >= STALL.watchMs && !asking && !ask.length && pages.get(tabId)?.since === page.since) pages.delete(tabId);
    }
    if (!pages.size && !asking) rest();
  }
  async function question(ask) {
    asking = true;
    const request = stalledRequest(`stalled-${io.now().toString(36)}-${++sequence}`, ask);
    const offered = await Promise.resolve().then(() => io.nativeMessage(request)).then(reply => readOffered(reply, request), () => null);
    verdicts = addVerdicts(verdicts, ask, offered, io.now());
    asking = false;
    await look();
  }
  function rest() {
    stop?.();
    if (timer !== null) io.cancel(timer);
    stop = timer = null;
  }
  function tick() {
    timer = io.schedule(() => { tick(); void look(); }, STALL.tickMs);
  }

  const see = event => {
    const page = pages.get(event.tabId);
    if (page) pages.set(event.tabId, seeRequest(page, event, io.now()));
  };

  return {
    /** A page starts to load, or a page without reloads goes to its next screen. */
    open(tabId, url, loaded = false) {
      const page = siteHost(url);
      if (!Number.isSafeInteger(tabId) || tabId < 0) return;
      // The next screen of the same site leaves the old names as silent as before.
      void ready.then(() => { if (!loaded || offers[tabId]?.page !== page) return setOffer(tabId, page, []); });
      if (!page) { pages.delete(tabId); return; }
      pages.set(tabId, { ...openPage(page, io.now()), loaded });
      stop ??= io.listen(see);
      if (timer === null) tick();
    },
    /** The page itself has come, so the network is alive. */
    loaded(tabId) {
      const page = pages.get(tabId);
      if (page) pages.set(tabId, { ...page, loaded: true });
    },
    close(tabId) { pages.delete(tabId); void ready.then(() => setOffer(tabId, null, [])); },
    offers: () => offers,
    async view(tabId) { await ready; return { hosts: offers[tabId]?.hosts ?? [] }; },
    async accept(tabId) {
      await ready;
      const offer = offers[tabId];
      if (!offer) return { status: 'page_changed', hosts: [] };
      // The person may have set a rule since then.
      const now = await io.sites(offer.hosts);
      if (now.status !== 'ready') return { status: now.status, hosts: offer.hosts };
      const hosts = now.sites.filter(movable).map(site => site.host);
      const done = hosts.length ? await io.sites(hosts, 'proxy') : now;
      if (done.status !== 'ready') return { status: done.status, hosts: offer.hosts };
      verdicts = Object.fromEntries(Object.entries(verdicts).filter(([host]) => !offer.hosts.includes(host)));
      if (offers[tabId] === offer) { await setOffer(tabId, offer.page, []); await io.reloadTab(tabId, offer.page); }
      return { status: 'ready', hosts: [], sites: done.sites };
    },
    async decline(tabId) {
      await ready;
      const hosts = offers[tabId]?.hosts ?? [];
      declined = decline(declined, hosts);
      await io.saveDeclined(declined);
      for (const [other, offer] of Object.entries(offers)) await setOffer(Number(other), offer.page, offer.hosts.filter(host => !hosts.includes(host)));
      return { status: 'ready', hosts: [] };
    },
    /** The person has chosen a way for these names, so there is nothing to offer. */
    async settled(hosts) {
      await ready;
      for (const [tabId, offer] of Object.entries(offers)) await setOffer(Number(tabId), offer.page, offer.hosts.filter(host => !hosts.includes(host)));
    },
  };
}
