/** Pure policy of one site's route: requests, checked replies and what the window shows. */
import { normalizeTarget } from './core.js';

const ROUTES = new Set(['proxy', 'direct', 'block', 'conditional']);
const STATUSES = new Set(['ready', 'busy', 'disabled', 'unsupported', 'error', 'invalid_request']);
const CHOICE = /^(?:direct|direct-unguarded|proxy|default|only-[a-z]{2})$/u;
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

/** The names a page takes its parts from: asked together, changed together. */
export const sitesRequest = (id, hosts, choice) => ({ version: 1, id, op: 'sites', hosts, ...(choice ? { choice } : {}) });

export function readSitesReply(reply, request) {
  if (!reply || reply.version !== 1 || reply.id !== request.id || !STATUSES.has(reply.status)) return { status: 'error', sites: null };
  const whole = Array.isArray(reply.sites) && reply.sites.length === request.hosts.length && reply.sites.every((site, at) => validSite(site, request.hosts[at]));
  return { status: reply.status === 'ready' && !whole ? 'error' : reply.status, sites: whole ? reply.sites : null };
}

const WAY = { proxy: 'Через VPN', direct: 'Напрямую', block: 'Закрыт правилом', conditional: 'По-разному' };
const lower = way => way[0].toLowerCase() + way.slice(1);
/** The one route worth offering: the other one. A closed site can only be opened. */
export const otherChoice = route => route === 'proxy' ? 'direct' : 'proxy';
const labelOf = site => site.countries.find(row => row.code === site.country)?.label;
/**
 * Leaving a country check shows the site the real country, so one press must not
 * do it: `warning` is shown first and a second press sends the choice.
 */
export function wayOut(site) {
  const choice = otherChoice(site.route);
  const guard = site.held ? `Группа «${site.held}» пускает этот сайт только из разрешённой страны.` : site.country ? `Для этого сайта выбрано «только ${labelOf(site) ?? site.country.toUpperCase()}».` : '';
  return choice === 'direct' && guard
    ? { choice: 'direct-unguarded', warning: `${guard} Напрямую защита не действует: сайт увидит вашу настоящую страну и адрес.` }
    : { choice, warning: '' };
}
const OPEN = { proxy: 'Открывать через VPN', direct: 'Открывать напрямую' };

/** `bypass`: Chrome goes past BezVPN, so the rule describes nothing yet. */
export function siteModel(site, bypass = false) {
  if (!site) return { way: '', detail: '', button: null, canReset: false, countries: [], country: '' };
  const label = labelOf(site);
  const rule = lower(WAY[site.route]) + (label ? `, только ${label}` : '');
  const [way, detail] = !site.running ? ['BezVPN выключен', `Когда включите, сайт пойдёт ${rule}.`]
    : bypass ? ['Мимо BezVPN', `Выбрано для сайта: ${rule}. Подействует, когда Chrome пойдёт через BezVPN.`]
      : [WAY[site.route] + (label ? `, только ${label}` : ''), ''];
  return { way, detail, button: { ...wayOut(site), label: OPEN[otherChoice(site.route)] }, canReset: site.chosen, countries: site.countries, country: site.country ?? '' };
}

/** Saved, but the site goes the old way: something stronger decides. */
export const ignored = (choice, site) => Boolean(site) && (choice === 'proxy' || choice === 'direct' || choice === 'direct-unguarded') && site.route !== choice.replace('-unguarded', '');

export function siteMessage(status, site, choice) {
  if (status === 'busy') return 'BezVPN занят другой операцией. Попробуйте через несколько секунд.';
  if (status === 'disabled') return 'BezVPN выключен. Включите его, чтобы менять маршрут сайта.';
  if (status === 'invalid_request') return 'Обновите BezVPN на компьютере, чтобы менять маршрут сайта отсюда.';
  if (status === 'page_changed') return 'На вкладке уже другой сайт. Маршрут не изменён.';
  // Without a known route the window already says what to do about the link.
  if (status === 'native_unavailable') return site ? 'Нет связи с BezVPN на этом компьютере.' : '';
  if (status === 'error') return 'Не удалось выполнить. Попробуйте ещё раз.';
  if (status === 'unsupported') return 'Этот сайт входит в группу. Её страну можно изменить в BezVPN.';
  if (ignored(choice, site)) return 'Ваш выбор сохранён, но в профиле BezVPN есть правило сильнее, поэтому путь прежний.';
  if (site?.running && site.exitConfirmed === false) return 'Сайт закрыт, пока BezVPN не подтвердит выход в этой стране. Если это не проходит, выберите другую страну.';
  if (site?.held && site.route === 'direct') return `Сайт видит вашу настоящую страну: группа «${site.held}», которая её проверяет, для него отключена.`;
  if (site?.held) return `Группа «${site.held}» следит, чтобы сайт открывался только из разрешённой страны.`;
  if (site?.group) return `Так задано группой «${site.group}». Ваш выбор здесь важнее.`;
  if (site?.route === 'conditional') return 'Путь зависит от адреса сервера или вида соединения.';
  return '';
}
