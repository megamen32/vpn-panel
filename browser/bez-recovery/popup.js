import { automaticNote, browserCard, failure, linkProblem, pageNews } from './popup-core.js';
import { createHostsPanel } from './page-hosts-panel.js';
import { createOfferCard } from './offer-card.js';
import { siteMessage, siteModel } from './site-core.js';

const automatic = document.querySelector('#automatic');
const voice = document.querySelector('#voice');
const more = document.querySelector('#more');
chrome.scripting.getRegisteredContentScripts({ids:['voice']}).then(scripts => {
  voice.checked = scripts.length === 1;
  // Only the Mac client can use it; elsewhere it is shown to be switched off.
  void chrome.runtime.getPlatformInfo().then(({ os }) => { more.hidden = os !== 'mac' && !voice.checked; });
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
const browserSection = document.querySelector('#browser-card');
const browserTitle = document.querySelector('#browser-title');
const automaticHint = document.querySelector('#automatic-note');
const connectionRow = document.querySelector('#connection-row');
const siteLabel = document.querySelector('#site-label');
const siteWay = document.querySelector('#site-way');
const siteDetail = document.querySelector('#site-detail');
const siteRetry = document.querySelector('#site-retry');
const siteChoice = document.querySelector('#site-choice');
const siteConfirm = document.querySelector('#site-confirm');
const siteWarning = document.querySelector('#site-warning');
const siteStay = document.querySelector('#site-stay');
const siteLeave = document.querySelector('#site-leave');
const siteCountryRow = document.querySelector('#site-country-row');
const siteCountry = document.querySelector('#site-country');
const siteNote = document.querySelector('#site-message');
const siteReset = document.querySelector('#site-reset');
let siteAnswer = null;
let siteBusy = false;
let tabId = -1;
let busy = false;
let enableProxy = false;
let bypass = false;
let hosts = null;
let confirming = false;
let errorPage = false;
let page = { status: 'unobserved', automatic: true, connection: null };

function say(element, text) {
  element.textContent = text;
  element.hidden = !text;
}

function renderSite() {
  const { site, status: result, host: name } = siteAnswer ?? { site: null, status: '', host: null };
  const model = siteModel(site, bypass);
  const usable = result !== 'no_site';
  if (name) host.textContent = name;
  const broken = siteBusy ? null : failure(page.status, { site, bypass, automatic: page.automatic, connection: page.connection });
  siteLabel.hidden = Boolean(broken) || !usable || !model.way || site?.running === false || siteBusy;
  if (siteBusy || broken || siteAnswer) say(siteWay, siteBusy ? 'Меняем путь…' : broken ? 'Сайт не открылся' : model.way);
  siteWay.dataset.way = broken ? 'failed' : siteBusy || bypass || !site?.running ? '' : site.route;
  say(siteDetail, siteBusy ? '' : broken ? broken.text : usable ? model.detail : 'Для этой страницы путь не выбирается.');
  // Loading again after a passing trouble; the button above changes the way.
  siteRetry.hidden = !broken || broken.trying || page.status === 'ready_to_retry';
  confirming = confirming && !siteBusy && Boolean(model.button?.warning);
  siteConfirm.hidden = !confirming;
  siteWarning.textContent = model.button?.warning ?? '';
  siteLeave.dataset.choice = model.button?.choice ?? '';
  siteChoice.hidden = !model.button || confirming || page.status === 'ready_to_retry';
  siteChoice.disabled = siteBusy || broken?.trying === true;
  siteChoice.textContent = model.button?.label ?? '';
  siteChoice.dataset.choice = model.button?.choice ?? '';
  // A page that did not open has no other names to show.
  hosts.site(name, broken ? undefined : site?.route);
  siteCountryRow.hidden = model.countries.length === 0;
  siteCountry.disabled = siteBusy;
  siteCountry.replaceChildren(new Option(site?.route === 'direct' ? 'Своя, без VPN' : 'Любая', ''), ...model.countries.map(row => new Option(`Только ${row.label}`, row.code)));
  siteCountry.value = model.country;
  siteReset.hidden = !model.canReset;
  siteReset.disabled = siteBusy;
  say(siteNote, siteBusy || !siteAnswer || !usable || confirming || (broken && result === 'ready' && siteAnswer.choice === undefined && !site?.held && site?.exitConfirmed !== false) ? '' : siteMessage(result, site, siteAnswer.choice));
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
  siteAnswer = { ...answer, site: answer.site ?? siteAnswer.site, choice: answer.status === 'ready' ? choice : undefined };
  siteBusy = false;
  if (answer.status === 'ready') {
    hosts.forget();
    errorPage = false;
    // The page loads anew: its former failure says nothing about the new way.
    page = { ...page, status: 'loading' };
  }
  renderSite();
}

function render(view) {
  if (!view || view.error) throw new Error('Unavailable');
  automatic.checked = view.automatic === true;
  automatic.disabled = busy;
  if (!siteAnswer?.host) host.textContent = view.host || 'Текущая вкладка';
  say(status, pageNews(view.status));
  repair.disabled = busy || !view.canRepair;
  // A chosen route does the same and for good, so one button is enough.
  repair.hidden = !view.canRepair || (Boolean(siteAnswer?.site) && view.status !== 'ready_to_retry');
  repair.textContent = view.status === 'ready_to_retry' ? 'Обновить страницу' : 'Попробовать через VPN';
  const running = siteAnswer?.site?.running;
  const card = browserCard(view.browserProxy, view.connection, running);
  browserSection.hidden = !card;
  browserTitle.textContent = card?.title ?? '';
  browserProxyStatus.textContent = card?.text ?? '';
  browserProxy.hidden = !card?.button;
  browserProxy.textContent = card?.button?.label ?? '';
  browserProxy.disabled = busy;
  enableProxy = card?.button?.enable === true;
  say(automaticHint, automaticNote(view.connection));
  say(connection, linkProblem(view.connection));
  connectionRow.hidden = connection.hidden;
  const before = page;
  // Chrome may show its error page although nobody told us of the failure.
  const now = view.status === 'unobserved' && errorPage ? 'failed' : view.status;
  page = { status: now, automatic: view.automatic === true, connection: view.connection };
  const passed = card?.bypass === true;
  const changed = bypass !== passed || before.status !== page.status || before.automatic !== page.automatic || before.connection?.status !== page.connection?.status;
  bypass = passed;
  if (changed && !siteBusy) renderSite();
  // The test may have given the site another way.
  if (before.status !== page.status && siteAnswer) void loadSite().catch(() => {});
}

/** Chrome refuses scripts on its own error page and says so. */
async function showsErrorPage() {
  try { await chrome.scripting.executeScript({ target: { tabId }, injectImmediately: true, func: () => true }); return false; }
  catch (error) { return /error page/iu.test(error?.message ?? ''); }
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
  catch { say(status, 'Расширение не отвечает. Закройте и снова откройте это окно.'); }
  finally { busy = false; automatic.disabled = false; refresh.disabled = false; browserProxy.disabled = false; }
}

automatic.addEventListener('change', () => { void action({ type: 'set_automatic', value: automatic.checked }); });
repair.addEventListener('click', () => { void action({ type: 'repair_tab' }); });
refresh.addEventListener('click', () => { void action({ type: 'connection' }); });
browserProxy.addEventListener('click', () => { void action({ type: 'set_browser_proxy', value: enableProxy }); });

siteChoice.addEventListener('click', () => {
  if (siteModel(siteAnswer?.site).button?.warning) {
    confirming = true;
    renderSite();
    siteStay.focus();
  } else if (siteChoice.dataset.choice) void chooseSite(siteChoice.dataset.choice);
});
siteStay.addEventListener('click', () => { confirming = false; renderSite(); siteChoice.focus(); });
siteLeave.addEventListener('click', () => { void chooseSite(siteLeave.dataset.choice); });
siteCountry.addEventListener('change', () => { void chooseSite(siteCountry.value ? `only-${siteCountry.value}` : 'proxy'); });
siteRetry.addEventListener('click', () => { errorPage = false; void chrome.tabs.reload(tabId); });
siteReset.addEventListener('click', () => { void chooseSite('default'); });

async function start() {
  const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
  tabId = tabs[0]?.id ?? -1;
  hosts = createHostsPanel(tabId, send);
  const offer = createOfferCard(send, () => hosts.forget());
  void offer();
  errorPage = await showsErrorPage();
  render(await send({ type: 'get_view' }));
  void loadSite().catch(() => { say(siteWay, ''); say(siteDetail, 'Не удалось узнать маршрут сайта.'); });
  const siteTimer = setInterval(() => {
    // Waiting for another change or for the country to be seen from outside.
    if (siteAnswer?.changing || siteAnswer?.site?.exitConfirmed === false) void loadSite().catch(() => {});
  }, 3000);
  window.addEventListener('pagehide', () => clearInterval(siteTimer), { once: true });
  await action({ type: 'connection' });
  const timer = setInterval(() => {
    if (!busy) void send({ type: 'get_view' }).then(render).catch(() => {});
    void offer();
  }, 1000);
  window.addEventListener('pagehide', () => clearInterval(timer), { once: true });
}

void start().catch(() => { say(status, 'Не удалось прочитать вкладку. Откройте окно снова.'); });
