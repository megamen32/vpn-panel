/** Pure words of the window: what is shown, when, and what the person can do about it. */
/** The page stands open; the words are only news about it. */
const NEWS = {
  recovered: 'Сайт не открывался, поэтому сутки он будет идти через VPN.',
  storage_unavailable: 'Chrome не даёт расширению сохранить настройки. Перезапустите Chrome.',
};
export const pageNews = status => NEWS[status] ?? '';

const QUIET = new Set(['unobserved', 'loading', 'loaded', ...Object.keys(NEWS)]);
/** Now being tried: the answer comes by itself. */
const TRYING = {
  probing: 'Проверяем, поможет ли VPN. Это может занять до минуты.',
  checking: 'VPN помог. Сейчас обновим страницу…',
  retrying: 'VPN помог. Обновляем страницу…',
};
/** The test ended with something to say, whatever rule the site has. */
const RESULT = {
  ready_to_retry: 'VPN помог. Осталось обновить страницу.',
  direct_available: 'Но напрямую сайт уже отвечает. Обновите страницу.',
  proxy_failed: 'Через VPN сайт тоже не отвечает. Возможно, дело в самом сайте.',
  retry_failed: 'После проверки обновили страницу, но она не открылась снова.',
  unsupported: 'Судя по ошибке, смена пути не поможет.',
};
/** Why the VPN was not tried by itself. */
const NOT_TRIED = {
  disabled: 'Автоматическая проба VPN выключена в BezVPN.',
  disconnected: 'BezVPN в этот момент был отключён, поэтому VPN не пробовали.',
  browser_proxy_unavailable: 'Отдельное подключение Chrome к BezVPN не отвечало, поэтому VPN не пробовали.',
  browser_proxy_changed: 'Подключение Chrome менялось во время проверки, поэтому она прервалась.',
  native_unavailable: 'BezVPN в этот момент не ответил, поэтому VPN не пробовали.',
  busy: 'BezVPN был занят, поэтому VPN не пробовали.',
  interrupted: 'Проверка прервалась.',
  background_pending: 'Проверка затянулась и ещё идёт.',
  finished_no_retry: 'Проверка закончилась. Обновите страницу.',
  cooldown: 'Этот сайт недавно проверяли. Сам BezVPN попробует снова через несколько минут.',
  rate_limited: 'Слишком много проверок подряд. Сам BezVPN попробует снова через минуту.',
  page_changed: 'Вкладка изменилась, поэтому страница не обновлена.',
  route_expired: 'Проверка устарела.',
};
const TRIED = { proxy: 'Пробовали через VPN.', direct: 'Пробовали напрямую.', block: 'Сайт закрыт правилом.', conditional: '' };

function whyNotTried(status, site, automatic, connection) {
  if (site?.route === 'direct' && site.chosen) return 'Для сайта стоит ваше правило «напрямую», поэтому VPN сам не включился.';
  if (site?.route === 'proxy') return '';
  if (status === 'failed') return automatic ? '' : 'Проба VPN при сбое выключена ниже.';
  if (status === 'disabled' && connection?.status === 'ready') return 'В профиле BezVPN сайту назначено открываться напрямую, поэтому VPN сам не включился.';
  return NOT_TRIED[status] ?? 'Проверка не закончилась.';
}

/**
 * The page did not open. That is the main news of the window: what was tried,
 * why nothing better happened by itself. Null while the page is in order.
 */
export function failure(status, { site = null, bypass = false, automatic = true, connection = null } = {}) {
  if (QUIET.has(status) || typeof status !== 'string') return null;
  const trying = Object.hasOwn(TRYING, status);
  const tried = bypass ? 'Chrome шёл мимо BezVPN.' : site && !site.running ? 'BezVPN выключен.' : TRIED[site?.route] ?? '';
  const why = status === 'proxy_failed' && site?.route === 'proxy' ? 'Возможно, дело в самом сайте.' : TRYING[status] ?? RESULT[status] ?? (bypass || (site && !site.running) ? '' : whyNotTried(status, site, automatic, connection));
  return { trying, text: [status === 'ready_to_retry' || trying ? '' : tried, why].filter(Boolean).join(' ') };
}

const OWN_PROXY = {
  enabling: 'Подключаем Chrome…',
  disabling: 'Отключаем…',
  checking: 'Проверяем подключение…',
  ready: 'Этот профиль Chrome сам отдаёт сайты в BezVPN. Если в BezVPN включён VPN для всего компьютера, отдельное подключение не нужно.',
  blocked: 'Подключить не удалось: прокси в этом Chrome задаёт другое расширение или администратор.',
  changed: 'Настройка прокси в Chrome изменилась. Отключите её и при необходимости подключите снова.',
  unavailable: 'Chrome настроен на BezVPN, но BezVPN не отвечает, и сайты могут не открываться. Включите BezVPN или отключите эту настройку.',
  storage_unavailable: 'Chrome не даёт расширению сохранить настройки. Отключить подключение можно.',
};

/**
 * Chrome follows the system by itself, so there is nothing to connect. The card
 * appears when Chrome goes past the client, or while our own proxy setting is on
 * and the person must be able to take it off.
 */
export function browserCard(proxy, connection, running) {
  if (proxy?.canDisable || proxy?.enabled) return {
    title: proxy.status === 'ready' ? 'Chrome подключён отдельно' : 'Отдельное подключение Chrome',
    text: OWN_PROXY[proxy.status] ?? OWN_PROXY.checking,
    button: { label: 'Отключить отдельное подключение', enable: false },
  };
  if (connection?.joinable) return {
    title: 'Chrome идёт мимо BezVPN',
    text: 'BezVPN сейчас работает только для программ, которые подключены к нему отдельно. Поэтому выбранный маршрут в Chrome не действует. Можно подключить этот профиль Chrome или включить в BezVPN VPN для всего компьютера.',
    button: { label: 'Подключить этот Chrome', enable: true },
    bypass: true,
  };
  // The client is on, but cannot take Chrome in: only its own window can help.
  if (running === true && connection && !connection.connected && ['disabled', 'disconnected'].includes(connection.status)) return {
    title: 'Chrome идёт мимо BezVPN',
    text: 'Выбранный маршрут в Chrome пока не действует. Откройте BezVPN и включите VPN для всего компьютера.',
    button: null,
    bypass: true,
  };
  return null;
}

/** Why the switch below does nothing now; empty when it works or the card already says it. */
export function automaticNote(connection) {
  return connection?.status === 'disabled' && connection.connected
    ? 'Сейчас не работает. В BezVPN выберите профиль Smart и включите «Пробовать недоступные сайты через VPN».' : '';
}

export const linkProblem = connection => connection?.status === 'native_unavailable'
  ? 'Нет связи с BezVPN. Проверьте, что он установлен, и в его настройках нажмите «Подготовить расширение».' : '';
