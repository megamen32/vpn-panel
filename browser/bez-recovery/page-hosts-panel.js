/** The list of the page's names on the screen, and the browser events that fill it. */
import { createPageHosts } from './page-hosts.js';
import { followSite, hostRows, hostsMessage } from './page-hosts-core.js';

const FILTER = ['https://*/*'];
const element = (tag, text, name) => Object.assign(document.createElement(tag), { textContent: text, className: name ?? '' });

/** Only for the tab in front of the person and only while the window is open. */
function listen(tabId, see) {
  const filter = { urls: FILTER, tabId };
  const seen = details => see(details.url, 'seen');
  const ok = details => see(details.url, 'ok');
  const failed = details => {
    // Stopped by the page or by a blocker, not by the network.
    see(details.url, /ERR_(?:ABORTED|BLOCKED_BY)/u.test(details.error) ? 'seen' : 'failed');
  };
  chrome.webRequest.onBeforeRequest.addListener(seen, filter);
  chrome.webRequest.onCompleted.addListener(ok, filter);
  chrome.webRequest.onErrorOccurred.addListener(failed, filter);
  return () => {
    chrome.webRequest.onBeforeRequest.removeListener(seen);
    chrome.webRequest.onCompleted.removeListener(ok);
    chrome.webRequest.onErrorOccurred.removeListener(failed);
  };
}
/** What the page has already loaded, from its own timing list, frames included. */
async function loaded(tabId) {
  try {
    const frames = await chrome.scripting.executeScript({
      target: { tabId, allFrames: true },
      func: () => [location.href, ...performance.getEntriesByType('resource').map(entry => entry.name)]
        .filter(name => /^https:/u.test(name)).map(name => new URL(name).origin + '/')
        .filter((origin, at, all) => all.indexOf(origin) === at),
    });
    return frames.flatMap(frame => frame.result ?? []);
  } catch { return []; }
}

export function createHostsPanel(tabId, send) {
  const at = name => document.querySelector(`#hosts-${name}`);
  const [card, open, panel, list, message, follow, reload] = ['card', 'open', 'panel', 'list', 'message', 'follow', 'reload'].map(at);
  let pageHost = null;
  let siteRoute;
  let state = null;
  let asking = null;

  function render() {
    if (!state) return;
    const rows = hostRows(state.seen, state.pageHost, state.routes);
    const all = followSite(state.seen, siteRoute, state.routes);
    open.hidden = state.open;
    panel.hidden = !state.open;
    const scrolled = list.scrollTop;
    list.replaceChildren(...rows.map(({ host, failed, way, button }) => {
      const row = element('li', '');
      const words = element('div', '');
      const press = (label, act) => {
        const made = Object.assign(element('button', label), { type: 'button', disabled: state.busy, onclick: act });
        made.setAttribute('aria-label', `${host}: ${label}`);
        return made;
      };
      const choose = () => { asking = null; void hosts.choose([host], button.choice); };
      const ask = to => () => { asking = to; render(); };
      if (asking === host && button.warning) {
        row.className = 'asking';
        words.append(element('b', host), element('span', button.warning));
        row.append(words, press('Оставить через VPN', ask(null)), press('Всё равно напрямую', choose));
      } else {
        words.append(element('b', host), element('span', failed ? `не загрузился, ${way}` : way, failed ? 'failed' : ''));
        row.append(words, press(button.label, button.warning ? ask(host) : choose));
      }
      return row;
    }));
    list.scrollTop = scrolled;
    list.querySelector('.asking')?.scrollIntoView({ block: 'nearest' });
    const text = state.busy ? 'Меняем путь…' : hostsMessage({ status: state.status, count: rows.length, changed: state.changed, choice: state.choice, sites: state.last });
    message.textContent = text;
    message.hidden = !text;
    follow.hidden = !all;
    follow.disabled = state.busy;
    follow.textContent = all?.label ?? '';
    follow.onclick = () => { if (all) void hosts.choose(all.hosts, all.choice); };
    reload.disabled = state.busy;
  }

  const hosts = createPageHosts({
    listen: see => listen(tabId, see),
    loaded: () => loaded(tabId),
    ask: (names, choice) => send({ type: choice ? 'choose_hosts' : 'get_hosts', hosts: names, choice }).then(answer => answer?.status ? answer : { status: 'error', sites: null }, () => ({ status: 'error', sites: null })),
    reload: () => chrome.tabs.reload(tabId),
    schedule: (callback, delay) => setTimeout(callback, delay),
    cancel: id => clearTimeout(id),
    show: next => { state = next; render(); },
  });
  open.addEventListener('click', () => { void hosts.open(); });
  reload.addEventListener('click', () => { void hosts.reload(); });
  window.addEventListener('pagehide', () => hosts.close(), { once: true });

  return {
    /** The site of the window's card: the list belongs to its page. */
    site(host, route) {
      card.hidden = !route;
      if (!route) return;
      siteRoute = route;
      if (host !== pageHost) hosts.forget(pageHost = host);
      else render();
    },
    forget: () => hosts.forget(pageHost),
  };
}
