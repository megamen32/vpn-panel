/** Pure words of the window: what is shown, when, and what the person can do about it. */
const REPAIR = {
  failed: 'Страница не открылась. Можно проверить, поможет ли VPN.',
  probing: 'Страница не открылась. Проверяем, поможет ли VPN…',
  checking: 'VPN помог. Сейчас обновим страницу…',
  retrying: 'VPN помог. Обновляем страницу…',
  recovered: 'Сайт не открывался, поэтому сутки он будет идти через VPN.',
  ready_to_retry: 'VPN помог. Осталось обновить страницу.',
  direct_available: 'Сайт отвечает и без VPN. Попробуйте обновить страницу.',
  proxy_failed: 'Через VPN сайт тоже не отвечает. Маршрут не изменён.',
  disabled: 'Страница не открылась. BezVPN не стал пробовать VPN: автоматический подбор выключен или у сайта есть ваше правило.',
  disconnected: 'Страница не открылась. Chrome сейчас идёт не через BezVPN, поэтому проверить сайт не удалось.',
  browser_proxy_unavailable: 'Страница не открылась, а связь Chrome с BezVPN не подтверждена.',
  browser_proxy_changed: 'Подключение Chrome изменилось во время проверки. Обновите страницу.',
  busy: 'BezVPN занят другой проверкой. Попробуйте чуть позже.',
  unsupported: 'Страница не открылась, но VPN с такой ошибкой не поможет.',
  native_unavailable: 'Страница не открылась, а BezVPN не отвечает.',
  interrupted: 'Проверка прервалась. Обновите страницу, чтобы попробовать снова.',
  background_pending: 'Проверка затянулась и ещё идёт. Обновите страницу чуть позже.',
  finished_no_retry: 'Проверка закончилась. Обновите страницу сами.',
  cooldown: 'Этот сайт недавно проверяли. Следующая проверка через несколько минут.',
  rate_limited: 'Слишком много проверок подряд. Подождите минуту.',
  page_changed: 'Вкладка изменилась, поэтому страница не обновлена.',
  retry_failed: 'Страница не открылась и после обновления.',
  route_expired: 'Проверка устарела. Обновите страницу, чтобы попробовать снова.',
  storage_unavailable: 'Chrome не даёт расширению сохранить настройки. Перезапустите Chrome.',
};
const QUIET = new Set(['unobserved', 'loading', 'loaded']);
export const repairMessage = status => QUIET.has(status) ? '' : REPAIR[status] ?? 'Проверка не закончилась. Обновите страницу, чтобы попробовать снова.';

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
