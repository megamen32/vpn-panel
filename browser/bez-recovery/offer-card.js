/** The card that offers the VPN for the names of the page that did not answer. */
import { offerWords } from './stall-core.js';
import { hostsMessage } from './page-hosts-core.js';

const SHOWN = 4;

export function createOfferCard(send, accepted) {
  const [card, title, text, names, accept, refuse, message] = ['card', 'title', 'text', 'names', 'accept', 'decline', 'message'].map(name => document.querySelector(`#offer-${name}`));
  let hosts = [];
  let busy = false;
  let said = '';

  function render() {
    card.hidden = !hosts.length;
    if (!hosts.length) return;
    const words = offerWords(hosts);
    title.textContent = words.title;
    text.textContent = words.text;
    names.textContent = hosts.slice(0, SHOWN).join(', ') + (hosts.length > SHOWN ? ` и ещё ${hosts.length - SHOWN}` : '');
    accept.textContent = busy ? 'Меняем путь…' : words.accept;
    refuse.textContent = words.decline;
    accept.disabled = refuse.disabled = busy;
    message.textContent = said;
    message.hidden = !said;
  }
  async function press(type) {
    if (busy) return;
    busy = true;
    said = '';
    render();
    const answer = await send({ type, hosts }).catch(() => null);
    busy = false;
    if (Array.isArray(answer?.hosts)) hosts = answer.hosts;
    if (type === 'accept_offer' && answer?.status === 'ready') accepted();
    said = answer?.status === 'ready' ? '' : hostsMessage({ status: answer?.status ?? 'error' });
    render();
  }
  accept.addEventListener('click', () => { void press('accept_offer'); });
  refuse.addEventListener('click', () => { void press('decline_offer'); });

  return async () => {
    if (busy) return;
    const answer = await send({ type: 'get_offer' }).catch(() => null);
    if (busy || !Array.isArray(answer?.hosts) || answer.hosts.join() === hosts.join()) return;
    hosts = answer.hosts;
    said = '';
    render();
  };
}
