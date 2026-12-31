/**
 * Notices the names that leave a page waiting and keeps an offer for its tab.
 * A page is watched only while it loads; every effect is injected.
 */
import {
  STALL, addVerdicts, decline, movable, notSilent, openPage, readDeclined, readOffered, readOffers, seeRequest, silentNames, sortNames, stalledRequest,
} from './stall-core.js';
import { siteHost } from './site-core.js';
import { MAX_HOSTS } from './page-hosts-core.js';

export function createStallWatch(io) {
  const pages = new Map();
  let offers = {};
  let declined = [];
  let verdicts = {};
  /** Names the person has just dealt with: host → until when not to offer. */
  const quiet = new Map();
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

  /** Takes names out of every offer at once, so that no tab is written back as it was before a wait. */
  async function withdraw(hosts) {
    const entries = Object.entries(offers);
    if (!entries.some(([, offer]) => offer.hosts.some(host => hosts.includes(host)))) return;
    offers = Object.fromEntries(entries
      .map(([tabId, offer]) => [tabId, { ...offer, hosts: offer.hosts.filter(host => !hosts.includes(host)) }])
      .filter(([, offer]) => offer.hosts.length));
    await Promise.all([io.saveOffers(offers), io.show(offers)]).catch(() => {});
  }

  async function look() {
    await ready;
    const now = io.now();
    for (const [tabId, page] of pages) {
      const dealt = [...declined, ...[...quiet].filter(([, until]) => until > now).map(([host]) => host)];
      const { offer, ask } = sortNames(silentNames(page, now), verdicts, dealt, now);
      const gone = notSilent(page);
      const hosts = [...new Set([...offers[tabId]?.page === page.page ? offers[tabId].hosts : [], ...offer])].filter(host => !gone.includes(host)).sort().slice(0, MAX_HOSTS);
      await setOffer(tabId, page.page, hosts);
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
      const page = /^https:/u.test(url ?? '') ? siteHost(url) : null;
      if (!Number.isSafeInteger(tabId) || tabId < 0) return;
      // The next screen of the same site leaves the old names as silent as before.
      void ready.then(() => { if (!loaded || offers[tabId]?.page !== page) return setOffer(tabId, page, []); });
      if (!page) { pages.delete(tabId); return; }
      const before = pages.get(tabId);
      // The same document goes on: what it has waited for still counts.
      pages.set(tabId, loaded && before?.page === page ? { ...before, loaded: true, since: io.now() } : { ...openPage(page, io.now()), loaded });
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
    async accept(tabId, shown) {
      await ready;
      const offer = offers[tabId];
      if (!offer) return { status: 'page_changed', hosts: [] };
      // A press is about the names that were on the screen.
      const named = offer.hosts.filter(host => shown.includes(host));
      if (!named.length) return { status: 'ready', hosts: offer.hosts };
      // The person may have set a rule since then.
      const now = await io.sites(named);
      if (now.status !== 'ready') return { status: now.status, hosts: offer.hosts };
      const hosts = now.sites.filter(movable).map(site => site.host);
      const done = hosts.length ? await io.sites(hosts, 'proxy') : now;
      if (done.status !== 'ready') return { status: done.status, hosts: offer.hosts };
      const same = offers[tabId]?.page === offer.page;
      await this.settled(named);
      if (same) await io.reloadTab(tabId, offer.page);
      return { status: 'ready', hosts: offers[tabId]?.hosts ?? [], sites: done.sites };
    },
    async decline(tabId, shown) {
      await ready;
      const hosts = (offers[tabId]?.hosts ?? []).filter(host => shown.includes(host));
      declined = decline(declined, hosts);
      await io.saveDeclined(declined);
      await withdraw(hosts);
      return { status: 'ready', hosts: offers[tabId]?.hosts ?? [] };
    },
    /** The person has chosen a way for these names, so there is nothing to offer. */
    async settled(hosts) {
      await ready;
      for (const host of hosts) quiet.set(host, io.now() + STALL.verdictMs);
      await withdraw(hosts);
    },
  };
}
