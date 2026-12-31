"use strict";

const byId = id => document.getElementById(id);
const scriptApi = "/api/vm/script";
const statusScript = "bezvpn-status.sh";

const request = async (path, init = {}) => {
  const response = await fetch(path, {credentials:"same-origin", cache:"no-store",
    redirect:"error", signal:AbortSignal.timeout(45000), ...init});
  if (response.status === 401) throw new Error("auth");
  if (!response.ok) throw new Error("api");
  const envelope = await response.json();
  if (!envelope || envelope.code !== 0 || !envelope.data) throw new Error("api");
  return envelope.data;
};

async function verifySession() {
  // NanoKVM v1.4.3's CheckToken returns 401 without the cookie, but permits
  // requests when Authentication == "disable". Never run even the fixed
  // read-only script when we cannot establish the protected session.
  const guest = await fetch(scriptApi, {credentials:"omit", cache:"no-store",
    redirect:"error", signal:AbortSignal.timeout(10000)});
  if (guest.status !== 401) throw new Error("unsafe");
  const listing = await request(scriptApi);
  if (!Array.isArray(listing.files) || listing.files.filter(name => name === statusScript).length !== 1)
    throw new Error("missing");
}

function privateIp(value) {
  if (typeof value !== "string" || !/^(?:0|[1-9][0-9]{0,2})(?:\.(?:0|[1-9][0-9]{0,2})){3}$/.test(value))
    return false;
  const [a,b,c,d] = value.split(".").map(Number);
  return [a,b,c,d].every(n => n <= 255) &&
    (a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168));
}

function telegramEndpoint(endpoint, address) {
  return endpoint !== null && typeof endpoint === "object"
    && Object.keys(endpoint).sort().join(",") === "address,lanOnly,port"
    && privateIp(endpoint.address) && endpoint.address === address
    && endpoint.lanOnly === true
    && Number.isInteger(endpoint.port) && endpoint.port >= 1 && endpoint.port <= 65535;
}

function typedReport(log) {
  if (typeof log !== "string" || log.length > 1024) throw new Error("api");
  const data = JSON.parse(log);
  if (!data || typeof data !== "object" || Object.keys(data).sort().join(",") !== "address,countries,telegram,working"
      || typeof data.working !== "boolean"
      || !(data.address === null || privateIp(data.address))
      || !Array.isArray(data.countries) || data.countries.length > 10
      || !data.countries.every(code => typeof code === "string" && /^[A-Z]{2}$/.test(code))
      || (data.working && data.address === null)
      || (data.telegram !== null && (!data.working || !telegramEndpoint(data.telegram, data.address)))
      || (!data.working && data.countries.length)) throw new Error("api");
  return data;
}

async function report() {
  const reply = await request(scriptApi + "/run", {
    method:"POST", headers:{"Content-Type":"application/json"},
    body:JSON.stringify({name:statusScript,type:"foreground"}),
  });
  return typedReport(reply.log);
}

function show(data) {
  byId("status").textContent = data.working ? "Работает" : "VPN пока не ответил";
  const names = new Intl.DisplayNames(["ru"], {type:"region"});
  byId("region").textContent = data.working
    ? (data.countries.length ? "Выход VPN: " + data.countries.map(code => names.of(code)).join(", ") : "Страна выхода пока не подтверждена.")
    : "";
  byId("router").textContent = data.address
    ? "В настройках DHCP укажите DNS-сервер " + data.address + "."
    : "Адрес платы ещё не определён.";
  byId("telegram").hidden = data.telegram === null;
  byId("telegram-unavailable").hidden = data.telegram !== null;
  if (data.telegram) {
    const params = new URLSearchParams({server:data.telegram.address,port:String(data.telegram.port)});
    byId("telegram").href = "tg://socks?" + params;
  } else {
    byId("telegram").removeAttribute("href");
  }
}

function lock(message) {
  byId("access").textContent = message;
  byId("access").hidden = false;
  byId("controls").hidden = true;
  for (const id of ["status","region","router"]) byId(id).textContent = "";
  byId("telegram").hidden = true;
  byId("telegram").removeAttribute("href");
}

let busy = false;
async function refresh() {
  if (busy) return;
  busy = true;
  byId("refresh").disabled = true;
  lock("Проверяем вход в Sipeed…");
  try {
    await verifySession();
    show(await report());
    byId("access").hidden = true;
    byId("controls").hidden = false;
  } catch (error) {
    lock(error.message === "auth" ? "Сначала войдите на странице «Пульт KVM»."
      : error.message === "unsafe" ? "Включите вход в настройках Sipeed."
      : "Шлюз BezVPN не ответил через раздел «Скрипты».");
  } finally {
    byId("refresh").disabled = false;
    busy = false;
  }
}

byId("refresh").addEventListener("click", refresh);
refresh();
