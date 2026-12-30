/** Pure list of the names a page takes its parts from, and what can be done with them. */
import { ignored, otherChoice, siteHost, wayOut } from './site-core.js';

export const MAX_HOSTS = 64;
const WAY = { proxy: 'через VPN', direct: 'напрямую', block: 'закрыт правилом', conditional: 'по-разному' };
const TO = { proxy: 'Через VPN', direct: 'Напрямую' };

/** Adds what was seen. Once a request got through, the name is not a broken one. */
export function addSeen(seen, pageHost, url, outcome) {
  const host = siteHost(url);
  if (!host || host === pageHost) return seen;
  const known = seen[host];
  if (known === undefined && Object.keys(seen).length >= MAX_HOSTS) return seen;
  const next = outcome === 'ok' || known === 'ok' ? 'ok' : outcome === 'failed' ? 'failed' : known ?? 'seen';
  return next === known ? seen : { ...seen, [host]: next };
}

const family = host => host.split('.').slice(-2).join('.');
/** Broken names first, then the site's own, then the rest by name. */
export function orderHosts(seen, pageHost) {
  const rank = host => (seen[host] === 'failed' ? 0 : 2) + (family(host) === family(pageHost) ? 0 : 1);
  return Object.keys(seen).sort((a, b) => rank(a) - rank(b) || (a < b ? -1 : 1));
}

/** One button in a row, always for the other way. */
export function hostRows(seen, pageHost, routes) {
  return orderHosts(seen, pageHost).filter(host => routes[host]).map(host => {
    const site = routes[host];
    return {
      host,
      failed: seen[host] === 'failed',
      way: WAY[site.route] + (site.held ? `, группа «${site.held}»` : ''),
      button: { ...wayOut(site), label: TO[otherChoice(site.route)] },
    };
  });
}

/**
 * Makes the rest go like the site itself. Names whose country is checked are
 * left alone: sending them directly is worth a press of its own.
 */
export function followSite(seen, siteRoute, routes) {
  if (siteRoute !== 'proxy' && siteRoute !== 'direct') return null;
  const hosts = Object.keys(seen).filter(host => routes[host] && routes[host].route !== siteRoute && !(siteRoute === 'direct' && wayOut(routes[host]).warning));
  return hosts.length < 2 ? null : { hosts, choice: siteRoute, label: `Остальные ${hosts.length} тоже ${WAY[siteRoute]}` };
}

const REFUSED = {
  busy: 'BezVPN занят другой операцией. Попробуйте через несколько секунд.',
  disabled: 'BezVPN выключен. Включите его, чтобы менять маршруты.',
  invalid_request: 'Обновите BezVPN на компьютере, чтобы видеть домены страницы.',
  native_unavailable: 'Нет связи с BezVPN на этом компьютере.',
};
export function hostsMessage({ status, count, changed, choice, sites }) {
  if (status !== 'ready') return REFUSED[status] ?? 'Не удалось выполнить. Попробуйте ещё раз.';
  if (sites?.some(site => ignored(choice, site))) return 'Выбор сохранён, но для части доменов в профиле BezVPN есть правило сильнее.';
  if (changed) return 'Готово. Обновите страницу, чтобы она загрузилась по-новому.';
  if (count >= MAX_HOSTS) return `Показаны первые ${MAX_HOSTS}.`;
  return count ? '' : 'Других доменов пока не видно. Обновите страницу, и они появятся здесь.';
}
