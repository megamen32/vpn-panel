/* telegram:start */
// One press gives Telegram on this computer the proxy of BezVPN. The link is
// tg:// on purpose: https://t.me would tell the address to the internet.

/** The port of the SOCKS proxy, from what the client itself reports. */
function telegramPort(address) {
  const port = Number(/^(?:(?:socks5h?:\/\/)?127\.0\.0\.1:)?(\d{1,5})$/.exec(String(address ?? ""))?.[1]);
  return port >= 1 && port <= 65535 ? port : null;
}
function telegramLink(port) {
  return "tg://socks?server=127.0.0.1&port=" + port;
}
/** What the block says now, or null where there is no use for it. Pure.
    On Android the proxy asks for a password and the VPN carries Telegram. */
function telegramView({platform, running, connection, socks}) {
  if (!platform || String(platform).startsWith("android")) return null;
  const port = telegramPort(socks);
  if (running !== true || !port) return {link: null, port, text:
    "Прокси BezVPN сейчас не работает, сначала включите BezVPN. Если Telegram уже настроен на этот прокси, он сейчас без связи: включите BezVPN или отключите прокси в Telegram."};
  return {link: telegramLink(port), port, text: connection === "vpn"
    ? "Сейчас через BezVPN идут все программы, Telegram тоже, и прокси ему не нужен. Он пригодится, если вы хотите, чтобы Telegram шёл через BezVPN и в режиме «Выключен»."
    : "Telegram будет ходить через BezVPN, даже в режиме «Выключен», когда остальные программы идут напрямую. Нажмите кнопку, и Telegram спросит, подключить ли прокси."};
}
function renderTelegram(data, platform) {
  const view = telegramView({platform, running: data.running, connection: data.connection, socks: data.proxy?.socks});
  for (const id of ["telegram-proxy", "telegram-help"]) document.getElementById(id).hidden = !view;
  if (!view) return;
  document.getElementById("telegram-text").textContent = view.text;
  const link = document.getElementById("telegram-link");
  link.hidden = !view.link;
  // Not the loud button where there is no need to press it.
  link.className = data.connection === "vpn" ? "secondary" : "primary";
  if (view.link) link.href = view.link; else link.removeAttribute("href");
  document.getElementById("telegram-port").textContent = view.port ? "порт " + view.port : "порт появится здесь, когда BezVPN включён";
}
/* telegram:end */
