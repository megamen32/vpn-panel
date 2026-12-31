"use strict";

const byId = id => document.getElementById(id);
const scriptApi = "/api/vm/script";
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));
const timeout = () => AbortSignal.timeout(10000);
const request = async (path, init = {}) => {
  const response = await fetch(path, {credentials:"same-origin", cache:"no-store", signal:timeout(), ...init});
  if (response.status === 401) throw new Error("auth");
  if (!response.ok) throw new Error("api");
  const envelope = await response.json();
  if (envelope.code !== 0) throw new Error("api");
  return envelope.data;
};

async function verifySession() {
  // Refuse to operate when the stock server has authentication disabled.
  const guest = await fetch(scriptApi, {credentials:"omit", cache:"no-store", signal:timeout()});
  if (guest.status !== 401) throw new Error("unsafe");
  await request(scriptApi);
}

async function report() {
  const reply = await request(scriptApi + "/run", {
    method:"POST", headers:{"Content-Type":"application/json"},
    body:JSON.stringify({name:"bezvpn.sh",type:"foreground"}),
  });
  return JSON.parse(reply.log);
}

function show(data) {
  byId("status").textContent = data.working ? "Работает" : "VPN пока не ответил";
  const names = new Intl.DisplayNames(["ru"], {type:"region"});
  byId("region").textContent = data.working
    ? (data.countries.length ? `Выход VPN: ${data.countries.map(code => names.of(code)).join(", ")}` : "Страна выхода определяется…")
    : "";
  byId("router").textContent = data.address
    ? `В настройках DHCP укажите DNS-сервер ${data.address}.`
    : "Адрес платы ещё не определён.";
  byId("telegram").hidden = !data.telegram || !data.address;
  byId("telegram-unavailable").hidden = !byId("telegram").hidden;
  if (!byId("telegram").hidden) {
    const params = new URLSearchParams({server:data.address,port:"21908"});
    byId("telegram").href = "tg://socks?" + params;
  } else {
    byId("telegram").removeAttribute("href");
  }
  byId("subscription").hidden = !data.subscription;
  byId("subscription-unavailable").hidden = !!data.subscription;
  byId("rules").replaceChildren(...Object.entries(data.sites).map(([domain, proxy]) => {
    const li = document.createElement("li");
    li.textContent = `${domain} — ${proxy ? "через VPN" : "напрямую"}`;
    return li;
  }));
}

function lock(message) {
  byId("access").textContent = message;
  byId("access").hidden = false;
  byId("controls").hidden = true;
  byId("link").value = "";
}

let busy = false;
async function save(change) {
  if (busy) return;
  busy = true;
  const buttons = [...document.querySelectorAll("button")];
  buttons.forEach(button => button.disabled = true);
  const feedback = byId("feedback");
  const json = new TextEncoder().encode(JSON.stringify(change));
  // Match the fixed inbox cap before sending any bytes to Sipeed.
  if (json.length > 3000) {
    feedback.textContent = "Ссылка слишком длинная.";
    busy = false;
    buttons.forEach(button => button.disabled = false);
    return;
  }
  const id = Array.from(crypto.getRandomValues(new Uint8Array(16)), b => b.toString(16).padStart(2, "0")).join("");
  const input = new FormData();
  // Sipeed requires .sh even for an inbox upload. The body is a single
  // comment, and only the fixed status script is ever sent to /run.
  const body = btoa(String.fromCharCode(...json));
  input.append("file", new Blob([`# bezvpn-v1 ${body}\n`], {type:"text/plain"}), `bezvpn-inbox-${id}.sh`);
  try {
    await verifySession();
    if (change.action === "subscription") {
      const current = await report();
      if (!current.subscription) {
        show(current);
        feedback.textContent = "Для ссылки на подписку нет защищённого временного хранилища.";
        return;
      }
    }
    feedback.textContent = "Проверяем и применяем…";
    await request(scriptApi + "/upload", {method:"POST",body:input});
    for (let attempt = 0; attempt < 72; attempt++) {
      if (attempt) await sleep(2500);
      const data = await report();
      show(data);
      if (Object.hasOwn(data.outcomes, id)) {
        feedback.textContent = data.outcomes[id] ? "Сохранено." : "Не удалось применить. Проверьте ссылку или домен и состояние VPN.";
        return;
      }
    }
    feedback.textContent = "Шлюз ещё не подтвердил изменение. Обновите статус перед повтором.";
  } catch (error) {
    if (error.message === "auth") lock("Сначала войдите в Sipeed на странице «Пульт KVM».");
    else if (error.message === "unsafe") lock("Включите вход в настройках Sipeed.");
    else feedback.textContent = "Связь с Sipeed прервалась. Обновите статус.";
  } finally {
    busy = false;
    buttons.forEach(button => button.disabled = false);
  }
}

async function refresh() {
  try {
    await verifySession();
    show(await report());
    byId("access").hidden = true;
    byId("controls").hidden = false;
  } catch (error) {
    lock(error.message === "auth" ? "Сначала войдите в Sipeed на странице «Пульт KVM»."
      : error.message === "unsafe" ? "Включите вход в настройках Sipeed."
      : "Шлюз BezVPN не ответил через раздел «Скрипты».");
  }
}

byId("refresh").addEventListener("click", refresh);
byId("subscription").addEventListener("submit", event => {
  event.preventDefault();
  if (busy) return;
  const link = byId("link").value;
  byId("link").value = "";
  save({action:"subscription",link});
});
byId("site").addEventListener("submit", event => {
  event.preventDefault();
  let host = byId("host").value.trim();
  if (!/^[\p{L}\p{M}\p{N}.-]+$/u.test(host)) {
    byId("feedback").textContent = "Укажите домен без https:// и пути.";
    return;
  }
  try { host = new URL("https://" + host).hostname; }
  catch { byId("feedback").textContent = "Укажите корректный домен."; return; }
  save({action:"site",host,proxy:byId("route").value === "vpn"});
});
refresh();
