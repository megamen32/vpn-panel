/** Pure policy of one site's route: requests, checked replies and what the window shows. */
import { normalizeTarget } from './core.js';

const ROUTES = new Set(['proxy', 'direct', 'block', 'conditional']);
const STATUSES = new Set(['ready', 'busy', 'disabled', 'unsupported', 'error', 'invalid_request']);
const CHOICE = /^(?:direct|proxy|default|only-[a-z]{2})$/u;
const text = (value, limit = 120) => typeof value === 'string' && value.length > 0 && value.length <= limit;
const optional = value => value === null || text(value);

/** A rule names a host, so the scheme and the port of the page do not matter. */
export function siteHost(raw) {
  if (typeof raw !== 'string' || raw.length > 8192) return null;
  try {
    const url = new URL(raw);
    if (url.protocol !== 'https:' && url.protocol !== 'http:') return null;
    return normalizeTarget(`https://${url.hostname}/`)?.host ?? null;
  } catch { return null; }
}

export const validChoice = choice => typeof choice === 'string' && CHOICE.test(choice);

export const siteRequest = (id, host, choice) => ({ version: 1, id, op: 'site', host, ...(choice ? { choice } : {}) });

function validSite(site, host) {
  return Boolean(site && typeof site === 'object' && site.host === host && ROUTES.has(site.route)
    && optional(site.group) && optional(site.held) && (site.country === null || /^[a-z]{2}$/u.test(site.country))
    && typeof site.chosen === 'boolean' && typeof site.running === 'boolean' && (site.exitConfirmed === null || typeof site.exitConfirmed === 'boolean')
    && Array.isArray(site.countries) && site.countries.length <= 32
    && site.countries.every(row => /^[a-z]{2}$/u.test(row?.code) && text(row.label)));
}

export function readSiteReply(reply, request) {
  if (!reply || reply.version !== 1 || reply.id !== request.id || !STATUSES.has(reply.status)) return { status: 'error', site: null };
  const site = validSite(reply.site, request.host) ? reply.site : null;
  return { status: reply.status === 'ready' && !site ? 'error' : reply.status, site };
}

const NOW = { proxy: 'через VPN', direct: 'напрямую', block: 'заблокирован', conditional: 'маршрут зависит от соединения' };
const PROXY = { choice: 'proxy', label: 'Открывать через VPN' };
const DIRECT = { choice: 'direct', label: 'Открывать напрямую' };

/** Only what would change something is offered. */
export function siteModel(site) {
  if (!site) return { now: '', buttons: [], canReset: false, countries: [], country: '' };
  const label = site.countries.find(row => row.code === site.country)?.label;
  const reason = site.held ?? site.group;
  const buttons = site.held ? [] : site.route === 'proxy' ? [DIRECT] : site.route === 'direct' ? [PROXY] : [PROXY, DIRECT];
  return {
    now: (site.running ? 'Сейчас: ' : 'BezVPN выключен. Когда включите: ') + NOW[site.route] + (label ? `, только ${label}` : reason ? `, группа «${reason}»` : ''),
    buttons,
    canReset: site.chosen && !site.held,
    countries: site.countries,
    country: site.country ?? '',
  };
}

export function siteMessage(status, site) {
  if (status === 'busy') return 'BezVPN занят другой операцией. Попробуйте через несколько секунд.';
  if (status === 'disabled') return 'BezVPN выключен. Включите его, чтобы менять маршрут сайта.';
  if (status === 'invalid_request') return 'Обновите BezVPN на компьютере, чтобы менять маршрут сайта отсюда.';
  if (status === 'page_changed') return 'На вкладке уже другой сайт. Маршрут не изменён.';
  if (status === 'native_unavailable') return 'Нет связи с BezVPN на этом компьютере.';
  if (status === 'error') return 'Не удалось выполнить. Маршрут показан выше, если его удалось прочитать.';
  if (site?.held) return `Маршрут этого сайта задаёт группа «${site.held}». Изменить её можно в BezVPN.`;
  if (status === 'unsupported') return 'Этот сайт входит в группу. Её страну можно изменить в BezVPN.';
  if (site?.running && site.exitConfirmed === false) return 'Сайт закрыт, пока BezVPN не подтвердит выход в этой стране. Если это не проходит, выберите другую страну.';
  return '';
}
