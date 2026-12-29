import { readSiteReply, readSitesReply, siteHost, siteRequest, sitesRequest, validChoice } from './site-core.js';
import { MAX_HOSTS } from './page-hosts-core.js';

const CONFIRM_TRIES = 6;
const CONFIRM_EVERY_MS = 5_000;

/** Reads and changes the route of the site on a tab. Every effect is injected. */
export function createSiteController(io) {
  let sequence = 0;
  let changing = null;

  async function hostOf(tabId) {
    try {
      const tab = await io.readTab(tabId);
      return siteHost(tab?.pendingUrl || tab?.url);
    } catch { return null; }
  }
  const nextId = () => `site-${io.now().toString(36)}-${++sequence}`;
  async function ask(host, choice) {
    const request = siteRequest(nextId(), host, choice);
    try { return readSiteReply(await io.nativeMessage(request), request); }
    catch { return { status: 'native_unavailable', site: null }; }
  }
  async function reload(tabId, host) {
    // The person may have gone elsewhere while the client was working.
    if (await hostOf(tabId) === host) await io.reloadTab(tabId).catch(() => {});
  }
  async function reloadWhenConfirmed(tabId, host, country) {
    for (let left = CONFIRM_TRIES; left > 0; left--) {
      await io.wait(CONFIRM_EVERY_MS);
      if (changing || await hostOf(tabId) !== host) return;
      const { site } = await ask(host);
      if (site && site.country !== country) return;
      if (site?.exitConfirmed) return reload(tabId, host);
    }
  }

  async function inspect(tabId) {
    const host = await hostOf(tabId);
    if (!host) return { host: null, status: 'no_site', site: null, changing: false };
    if (changing) return { host, status: 'ready', site: null, changing: true };
    return { host, ...await ask(host), changing: false };
  }

  async function choose(tabId, host, choice) {
    if (!validChoice(choice) || typeof host !== 'string') return { host: null, status: 'error', site: null, changing: false };
    if (changing) return { host, status: 'busy', site: null, changing: true };
    changing = host;
    try {
      if (await hostOf(tabId) !== host) return { host, status: 'page_changed', site: null, changing: false };
      const result = await ask(host, choice);
      if (result.status === 'ready') {
        if (result.site.exitConfirmed === false) void reloadWhenConfirmed(tabId, host, result.site.country);
        else await reload(tabId, host);
      }
      return { host, ...result, changing: false };
    } finally { changing = null; }
  }

  /** Several names at once. The page is not reloaded: the person may change a few more. */
  async function many(hosts, choice) {
    const known = choice === undefined || choice === 'direct' || choice === 'proxy' || choice === 'default' || (choice === 'direct-unguarded' && hosts?.length === 1);
    const clean = Array.isArray(hosts) && hosts.length > 0 && hosts.length <= MAX_HOSTS && hosts.every(host => typeof host === 'string' && siteHost(`https://${host}/`) === host);
    if (!clean || !known) return { status: 'error', sites: null };
    if (choice && changing) return { status: 'busy', sites: null };
    const request = sitesRequest(nextId(), hosts, choice);
    if (choice) changing = hosts[0];
    try { return readSitesReply(await io.nativeMessage(request), request); }
    catch { return { status: 'native_unavailable', sites: null }; }
    finally { if (choice) changing = null; }
  }
  return { inspect, choose, many };
}
