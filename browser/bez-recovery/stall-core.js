/**
 * Pure memory of what a page waited for in vain. Whether that is enough for an
 * offer is not decided here: the client counts and asks the names by itself.
 */
import { siteHost } from './site-core.js';

export const STALL = Object.freeze({
  /** How long a page is watched after it starts to load. Shorter than the life of an idle worker. */
  watchMs: 20_000,
  /** The client's own patience with a site that has got the request. */
  silentMs: 6_000,
  tickMs: 3_000,
  /** The client is not asked about the same name again so soon. */
  verdictMs: 600_000,
  retryMs: 60_000,
  maxAsked: 8,
  maxRequests: 1_000,
  maxDeclined: 500,
});

/** The name was reached for, but nobody answered. A refusal, a certificate or a blocker is another story. */
/** DNS does not know the name: a blocker of ads looks just like that. */
const UNKNOWN = /ERR_NAME_NOT_RESOLVED$/u;
const SILENT = /ERR_(?:CONNECTION_(?:TIMED_OUT|RESET|CLOSED|FAILED)|TIMED_OUT|EMPTY_RESPONSE|ADDRESS_UNREACHABLE)$/u;

export const openPage = (page, now) => ({ page, since: now, loaded: false, answered: [], unknown: [], failed: {}, pending: {} });

/** One event of a request of the page. Returns the next memory of the page. */
export function seeRequest(page, { type, requestId, url, error }, now) {
  const host = siteHost(url);
  // The client asks on 443 and the rule covers the whole name: another port says nothing about either.
  if (!host || !/^https:/u.test(url) || new URL(url).port) return page;
  const { [requestId]: before, ...pending } = page.pending;
  if (type === 'sent') {
    if (host === page.page || page.answered.includes(host) || Object.keys(pending).length >= STALL.maxRequests) return before ? { ...page, pending } : page;
    return { ...page, pending: { ...pending, [requestId]: { host, at: now } } };
  }
  if (type === 'answered') return page.answered.includes(host) ? { ...page, pending } : { ...page, pending, answered: [...page.answered, host] };
  if (UNKNOWN.test(error ?? '')) return { ...page, pending, unknown: [...page.unknown.filter(name => name !== host), host] };
  if (!SILENT.test(error ?? '') || host === page.page) return { ...page, pending };
  return { ...page, pending, failed: { ...page.failed, [host]: [...page.failed[host] ?? [], now].slice(-STALL.maxAsked) } };
}

/** Names that turned out not to be silent: whatever was offered for them is withdrawn. */
export const notSilent = page => [...page.answered, ...page.unknown];

/** The names that have not answered once, with the ages of their silence. */
export function silentNames(page, now) {
  if (!page.loaded) return {};
  const waited = Object.values(page.pending).filter(({ at }) => now - at >= STALL.silentMs).map(({ host, at }) => [host, at]);
  const failed = Object.entries(page.failed).flatMap(([host, times]) => times.map(at => [host, at]));
  const excluded = notSilent(page);
  return [...failed, ...waited].filter(([host]) => !excluded.includes(host)).reduce((names, [host, at]) => ({
    ...names, [host]: [...names[host] ?? [], Math.max(0, now - at)].slice(0, STALL.maxAsked),
  }), {});
}

/** `verdicts`: {host: {until, offered}}. What to offer already, and what to ask the client about. */
export function sortNames(names, verdicts, declined, now) {
  const open = Object.keys(names).filter(host => !declined.includes(host)).sort();
  const known = host => verdicts[host]?.until > now;
  return {
    offer: open.filter(host => known(host) && verdicts[host].offered),
    ask: open.filter(host => !known(host)).slice(0, STALL.maxAsked).map(host => ({ host, agesMs: names[host] })),
  };
}

export function addVerdicts(verdicts, asked, offered, now) {
  const until = now + (offered ? STALL.verdictMs : STALL.retryMs);
  const fresh = Object.entries(verdicts).filter(([, verdict]) => verdict.until > now);
  return Object.fromEntries([...fresh, ...asked.map(({ host }) => [host, { until, offered: offered?.includes(host) === true }])]);
}

export const stalledRequest = (id, asked) => ({ version: 1, id, op: 'stalled', stalled: asked });

/** The names the client agrees to offer; null when it did not answer the question. */
export function readOffered(reply, request) {
  if (reply?.version !== 1 || reply.id !== request.id || reply.status !== 'ready' || !Array.isArray(reply.sites)) return null;
  const offered = reply.sites.filter(site => movable(site)).map(site => site.host);
  return request.stalled.map(({ host }) => host).filter(host => offered.includes(host));
}
/** A rule of the person is never touched by an offer. */
export const movable = site => site?.route === 'direct' && site.chosen === false && !site.held;

export const decline = (declined, hosts) => [...declined.filter(host => !hosts.includes(host)), ...hosts].slice(-STALL.maxDeclined);
export const readDeclined = value => Array.isArray(value) ? value.filter(host => typeof host === 'string' && siteHost(`https://${host}/`) === host).slice(-STALL.maxDeclined) : [];

/** Offers survive the sleep of the worker, so they are read back with care. */
export function readOffers(value) {
  if (!value || typeof value !== 'object') return {};
  return Object.fromEntries(Object.entries(value).filter(([tabId, offer]) => /^\d+$/u.test(tabId) && typeof offer?.page === 'string' && Array.isArray(offer.hosts))
    .map(([tabId, offer]) => [tabId, { page: offer.page, hosts: readDeclined(offer.hosts) }]).filter(([, offer]) => offer.hosts.length));
}

const plural = (count, [one, few, many]) => count % 10 === 1 && count % 100 !== 11 ? one
  : [2, 3, 4].includes(count % 10) && ![12, 13, 14].includes(count % 100) ? few : many;
export function offerWords(hosts) {
  const count = hosts.length;
  const single = count === 1;
  return {
    title: `${count} ${plural(count, ['домен не ответил', 'домена не ответили', 'доменов не ответили'])}`,
    text: `Страница ${single ? 'обращается к нему' : 'обращается к ним'} напрямую, и без ${single ? 'него' : 'них'} часть страницы может не работать.`,
    accept: single ? 'Открыть его через VPN' : 'Открыть их через VPN',
    decline: single ? 'Больше не предлагать для него' : 'Больше не предлагать для них',
  };
}
