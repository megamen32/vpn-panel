const automatic = document.querySelector('#automatic');
const repair = document.querySelector('#repair');
const refresh = document.querySelector('#refresh');
const host = document.querySelector('#host');
const status = document.querySelector('#status');
const connection = document.querySelector('#connection');
const browserProxy = document.querySelector('#browser-proxy');
const browserProxyStatus = document.querySelector('#browser-proxy-status');
let tabId = -1;
let busy = false;
let canDisableProxy = false;

const messages = {
  unobserved: 'Пока нет подходящей ошибки. После установки расширения откройте нужную страницу заново.',
  loading: 'Страница загружается. При сетевой ошибке проверим доступ через VPN.',
  loaded: 'Основной запрос страницы завершён. Восстановление не требуется.',
  failed: 'Не удалось загрузить страницу. Можно проверить доступ через VPN.',
  probing: 'BezVPN сравнивает доступ напрямую и через VPN…',
  checking: 'VPN помог. Проверяем, что вкладка всё ещё открыта на этой странице…',
  retrying: 'Временное правило сохранено. Повторяем загрузку один раз…',
  recovered: 'Повторный запрос завершён. Домен использует временное правило BezVPN.',
  ready_to_retry: 'VPN помог, правило сохранено. Можно обновить эту страницу.',
  direct_available: 'Сайт отвечает напрямую. Добавлять правило VPN не нужно.',
  proxy_failed: 'Проверка через VPN тоже не прошла. Правило не добавлено.',
  disabled: 'BezVPN не разрешил автоматическое правило. Включите профиль Smart и «Пробовать недоступные сайты через VPN»; проверьте свои правила «Напрямую» и «Блокировать».',
  disconnected: 'Для режима «Локальный прокси» подключите Chrome к BezVPN кнопкой выше. В клиенте должны быть включены профиль Smart и «Пробовать недоступные сайты через VPN».',
  browser_proxy_unavailable: 'Подключение Chrome к BezVPN не подтверждено. Проверьте состояние подключения выше; автоматический повтор остановлен.',
  browser_proxy_changed: 'Настройка подключения Chrome изменилась. Автоматический повтор отменён; после проверки подключения откройте страницу заново.',
  busy: 'Клиент занят другой проверкой. Попробуйте чуть позже.',
  unsupported: 'Эту ошибку или адрес автоматическое восстановление не обрабатывает.',
  invalid_request: 'Клиент отклонил запрос. Проверьте версии BezVPN и расширения.',
  invalid_reply: 'Ответ клиента не прошёл проверку. Страница не перезагружена.',
  error: 'Клиент не смог завершить проверку. Страница не перезагружена.',
  native_unavailable: 'Нет связи с BezVPN. Включите интеграцию с браузером в клиенте.',
  interrupted: 'Предыдущая проверка была прервана. Откройте страницу заново для новой попытки.',
  background_pending: 'Проверка продолжается в клиенте. Автоперезагрузка этой вкладки отменена; дождитесь результата.',
  finished_no_retry: 'Клиент ответил после тайм-аута. Автоперезагрузка отменена; откройте страницу самостоятельно.',
  cooldown: 'Этот домен недавно проверяли. Следующая проверка доступна через несколько минут.',
  rate_limited: 'Много проверок подряд. Подождите минуту и попробуйте снова.',
  page_changed: 'Состояние вкладки изменилось. Автоматическая перезагрузка отменена.',
  retry_failed: 'Повторная загрузка не удалась. Автоматических повторов больше не будет.',
  route_expired: 'Срок временного правила истёк. Откройте страницу заново для новой проверки.',
  storage_unavailable: 'Не удалось сохранить состояние расширения. Автоматические действия остановлены.',
};

const proxyMessages = {
  off: 'Выключено. В режиме «Локальный прокси» эта кнопка подключает браузер к BezVPN.',
  enabling: 'Подключаем этот профиль Chrome и проверяем применённую настройку…',
  disabling: 'Убираем настройку BezVPN из этого профиля Chrome…',
  checking: 'Проверяем подключение Chrome и доступность клиента…',
  ready: 'Chrome подключён к BezVPN. Для сайтов действуют правила профиля Smart.',
  blocked: 'Прокси управляется другим расширением или политикой Chrome. Подключение BezVPN не подтверждено.',
  changed: 'Настройка Chrome отличается от проверенной. Отключите настройку BezVPN, затем подключите снова, если хотите её восстановить.',
  unavailable: 'Локальный клиент недоступен или не готов. Если настройка Chrome уже включена, она сохранена. «Отключить» вернёт обычную настройку подключения.',
  storage_unavailable: 'Не удалось сохранить состояние. Подключение не подтверждено; кнопкой «Отключить» можно убрать настройку этого расширения.',
};

function render(view) {
  if (!view || view.error) throw new Error('Unavailable');
  automatic.checked = view.automatic === true;
  automatic.disabled = busy;
  host.textContent = view.host || 'Текущая вкладка';
  status.textContent = messages[view.status] || 'Проверка не завершена. Откройте страницу заново.';
  repair.disabled = busy || !view.canRepair;
  const proxy = view.browserProxy;
  canDisableProxy = proxy?.canDisable === true || proxy?.enabled === true;
  browserProxy.textContent = canDisableProxy ? 'Отключить Chrome от BezVPN' : 'Подключить Chrome к BezVPN';
  browserProxy.disabled = busy;
  browserProxyStatus.textContent = proxyMessages[proxy?.status] || 'Не удалось проверить настройку Chrome. Нажмите «Проверить».';
  const client = view.connection;
  if (client?.status === 'unsupported') {
    connection.textContent = 'Восстановление браузера в этой версии BezVPN доступно на macOS.';
  } else if (['ready', 'disabled', 'disconnected'].includes(client?.status)) {
    connection.textContent = !client.enabled ? 'BezVPN доступен. Включите в клиенте профиль Smart и «Пробовать недоступные сайты через VPN».' : !client.connected ? 'Подключение браузера не подтверждено. Проверьте «Chrome через BezVPN» выше или выбранный режим клиента.' : 'BezVPN подключён';
  } else {
    connection.textContent = 'В BezVPN включите интеграцию с браузером, затем нажмите «Проверить».';
  }
}

const send = message => chrome.runtime.sendMessage({ ...message, tabId });

async function action(message) {
  if (busy) return;
  busy = true;
  automatic.disabled = true;
  repair.disabled = true;
  refresh.disabled = true;
  browserProxy.disabled = true;
  try { const view = await send(message); busy = false; render(view); }
  catch { status.textContent = 'Расширение недоступно. Закройте и снова откройте эту панель.'; }
  finally { busy = false; automatic.disabled = false; refresh.disabled = false; browserProxy.disabled = false; }
}

automatic.addEventListener('change', () => { void action({ type: 'set_automatic', value: automatic.checked }); });
repair.addEventListener('click', () => { void action({ type: 'repair_tab' }); });
refresh.addEventListener('click', () => { void action({ type: 'connection' }); });
browserProxy.addEventListener('click', () => { void action({ type: 'set_browser_proxy', value: !canDisableProxy }); });

async function start() {
  const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
  tabId = tabs[0]?.id ?? -1;
  render(await send({ type: 'get_view' }));
  await action({ type: 'connection' });
  const timer = setInterval(() => {
    if (!busy) void send({ type: 'get_view' }).then(render).catch(() => {});
  }, 1000);
  window.addEventListener('pagehide', () => clearInterval(timer), { once: true });
}

void start().catch(() => { status.textContent = 'Не удалось прочитать состояние вкладки. Откройте панель снова.'; });
