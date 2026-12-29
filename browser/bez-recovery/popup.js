import { siteMessage, siteModel } from './site-core.js';

const automatic = document.querySelector('#automatic');
const voice = document.querySelector('#voice');
chrome.scripting.getRegisteredContentScripts({ids:['voice']}).then(scripts => {
  voice.checked = scripts.length === 1;
  voice.disabled = false;
  voice.onchange = async () => {
    voice.disabled = true;
    try {
      if (!await chrome.runtime.sendMessage({type:'set_voice', enabled:voice.checked})) voice.checked = !voice.checked;
    } finally { voice.disabled = false; }
  };
});
const repair = document.querySelector('#repair');
const refresh = document.querySelector('#refresh');
const host = document.querySelector('#host');
const status = document.querySelector('#status');
const connection = document.querySelector('#connection');
const browserProxy = document.querySelector('#browser-proxy');
const browserProxyStatus = document.querySelector('#browser-proxy-status');
const siteNow = document.querySelector('#site-now');
const siteButtons = document.querySelector('#site-buttons');
const siteCountryRow = document.querySelector('#site-country-row');
const siteCountry = document.querySelector('#site-country');
const siteNote = document.querySelector('#site-message');
const siteReset = document.querySelector('#site-reset');
let siteAnswer = null;
let siteBusy = false;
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

const QUIET = new Set(['unobserved', 'loading', 'loaded']);

function renderSite() {
  const { site, status: result, host: name } = siteAnswer;
  const model = siteModel(site);
  if (name) host.textContent = name;
  siteNow.textContent = siteBusy ? 'Меняем маршрут и обновляем страницу…' : result === 'no_site' ? 'Для этой страницы маршрут не выбирается.' : model.now;
  siteNow.hidden = !siteNow.textContent;
  siteButtons.replaceChildren(...model.buttons.map(({ choice, label }) => {
    const button = document.createElement('button');
    button.type = 'button';
    button.textContent = label;
    button.dataset.choice = choice;
    button.disabled = siteBusy;
    return button;
  }));
  siteCountryRow.hidden = model.countries.length === 0;
  siteCountry.disabled = siteBusy;
  siteCountry.replaceChildren(new Option('Любая', ''), ...model.countries.map(row => new Option(`Только ${row.label}`, row.code)));
  siteCountry.value = model.country;
  siteReset.hidden = !model.canReset;
  siteReset.disabled = siteBusy;
  siteNote.textContent = siteBusy || result === 'no_site' ? '' : siteMessage(result, site);
  siteNote.hidden = !siteNote.textContent;
}

async function loadSite() {
  if (siteBusy) return;
  const answer = await send({ type: 'get_site' });
  if (siteBusy) return;
  siteBusy = answer.changing === true;
  siteAnswer = answer;
  renderSite();
  siteBusy = false;
}

async function chooseSite(choice) {
  if (siteBusy || !siteAnswer?.host) return;
  siteBusy = true;
  renderSite();
  let answer;
  try { answer = await send({ type: 'choose_site', host: siteAnswer.host, choice }); }
  catch { answer = { ...siteAnswer, status: 'error' }; }
  // A refusal without a view leaves the last known route on the screen.
  siteAnswer = { ...answer, site: answer.site ?? siteAnswer.site };
  siteBusy = false;
  renderSite();
}

function render(view) {
  if (!view || view.error) throw new Error('Unavailable');
  automatic.checked = view.automatic === true;
  automatic.disabled = busy;
  if (!siteAnswer?.host) host.textContent = view.host || 'Текущая вкладка';
  // The route above says enough about a page that simply opened.
  status.hidden = QUIET.has(view.status);
  status.textContent = messages[view.status] || 'Проверка не завершена. Откройте страницу заново.';
  repair.disabled = busy || !view.canRepair;
  // A chosen route does the same and for good, so one button is enough.
  repair.hidden = !view.canRepair || (Boolean(siteAnswer?.site) && view.status !== 'ready_to_retry');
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

siteButtons.addEventListener('click', event => {
  const choice = event.target.closest('[data-choice]')?.dataset.choice;
  if (choice) void chooseSite(choice);
});
siteCountry.addEventListener('change', () => { void chooseSite(siteCountry.value ? `only-${siteCountry.value}` : 'proxy'); });
siteReset.addEventListener('click', () => { void chooseSite('default'); });

async function start() {
  const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
  tabId = tabs[0]?.id ?? -1;
  render(await send({ type: 'get_view' }));
  void loadSite().catch(() => { siteNow.textContent = 'Не удалось узнать маршрут сайта.'; });
  const siteTimer = setInterval(() => {
    // Waiting for another change or for the country to be seen from outside.
    if (siteAnswer?.changing || siteAnswer?.site?.exitConfirmed === false) void loadSite().catch(() => {});
  }, 3000);
  window.addEventListener('pagehide', () => clearInterval(siteTimer), { once: true });
  await action({ type: 'connection' });
  const timer = setInterval(() => {
    if (!busy) void send({ type: 'get_view' }).then(render).catch(() => {});
  }, 1000);
  window.addEventListener('pagehide', () => clearInterval(timer), { once: true });
}

void start().catch(() => { status.textContent = 'Не удалось прочитать состояние вкладки. Откройте панель снова.'; });
