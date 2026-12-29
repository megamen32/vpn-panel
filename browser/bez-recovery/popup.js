import { automaticNote, browserCard, linkProblem, repairMessage } from './popup-core.js';
import { createHostsPanel } from './page-hosts-panel.js';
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

function say(element, text) {
  element.textContent = text;
  element.hidden = !text;
}

function renderSite() {
  const { site, status: result, host: name } = siteAnswer;
  const model = siteModel(site, bypass);
  const usable = result !== 'no_site';
  if (name) host.textContent = name;
  siteLabel.hidden = !usable || !model.way || site?.running === false || siteBusy;
  say(siteWay, siteBusy ? 'Меняем путь…' : model.way);
  siteWay.dataset.way = siteBusy || bypass || !site?.running ? '' : site.route;
  say(siteDetail, siteBusy ? '' : usable ? model.detail : 'Для этой страницы путь не выбирается.');
  confirming = confirming && !siteBusy && Boolean(model.button?.warning);
  siteConfirm.hidden = !confirming;
  siteWarning.textContent = model.button?.warning ?? '';
  siteLeave.dataset.choice = model.button?.choice ?? '';
  siteChoice.hidden = !model.button || confirming;
  siteChoice.disabled = siteBusy;
  siteChoice.textContent = model.button?.label ?? '';
  siteChoice.dataset.choice = model.button?.choice ?? '';
  hosts.site(name, site?.route);
  siteCountryRow.hidden = model.countries.length === 0;
  siteCountry.disabled = siteBusy;
  siteCountry.replaceChildren(new Option(site?.route === 'direct' ? 'Своя, без VPN' : 'Любая', ''), ...model.countries.map(row => new Option(`Только ${row.label}`, row.code)));
  siteCountry.value = model.country;
  siteReset.hidden = !model.canReset;
  siteReset.disabled = siteBusy;
  say(siteNote, siteBusy || !usable || confirming ? '' : siteMessage(result, site, siteAnswer.choice));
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
  if (answer.status === 'ready') hosts.forget();
  renderSite();
}

function render(view) {
  if (!view || view.error) throw new Error('Unavailable');
  automatic.checked = view.automatic === true;
  automatic.disabled = busy;
  if (!siteAnswer?.host) host.textContent = view.host || 'Текущая вкладка';
  say(status, repairMessage(view.status));
  repair.disabled = busy || !view.canRepair;
  // A chosen route does the same and for good, so one button is enough.
  repair.hidden = !view.canRepair || (Boolean(siteAnswer?.site) && view.status !== 'ready_to_retry');
  const running = siteAnswer?.site?.running;
  const card = browserCard(view.browserProxy, view.connection, running);
  browserSection.hidden = !card;
  if (bypass !== (card?.bypass === true)) {
    bypass = !bypass;
    if (siteAnswer && !siteBusy) renderSite();
  }
  browserTitle.textContent = card?.title ?? '';
  browserProxyStatus.textContent = card?.text ?? '';
  browserProxy.hidden = !card?.button;
  browserProxy.textContent = card?.button?.label ?? '';
  browserProxy.disabled = busy;
  enableProxy = card?.button?.enable === true;
  say(automaticHint, automaticNote(view.connection));
  say(connection, linkProblem(view.connection));
  connectionRow.hidden = connection.hidden;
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
siteReset.addEventListener('click', () => { void chooseSite('default'); });

async function start() {
  const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
  tabId = tabs[0]?.id ?? -1;
  hosts = createHostsPanel(tabId, send);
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
  }, 1000);
  window.addEventListener('pagehide', () => clearInterval(timer), { once: true });
}

void start().catch(() => { say(status, 'Не удалось прочитать вкладку. Откройте окно снова.'); });
