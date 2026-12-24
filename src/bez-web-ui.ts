import { BEZ_CONFIRMATION_JS } from "./bez-confirmation-ui.js";
import { BEZ_SUPPORT_BANNER_HTML, BEZ_SUPPORT_HTML, BEZ_SUPPORT_JS } from "./bez-support-ui.js";
import { BEZ_PLATFORM_UI_JS } from "./bez-platform-ui.js";
/** The same local dashboard and design primitives on both platforms. */
export const BEZ_WEB_BASE_CSS = String.raw`    :root {
      color-scheme: dark;
      font-family: -apple-system, BlinkMacSystemFont, "SF Pro Display", "Segoe UI", sans-serif;
      --bg: #10121a; --side: #12151e; --panel: #191c27; --field: #131620;
      --line: #303645; --text: #eef0f6; --muted: #a5aec0;
      --violet: #9f8aef; --violet-pale: #d0c4ff; --mint: #b5e9a1;
      --surface: #202432; --hover: #2a3040; --selected: #2c2843;
      --success-bg: #1c3028; --danger-bg: #32232e;
      --radius: 14px; --control-radius: 9px;
      background: var(--bg); color: var(--text);
    }
    * { box-sizing: border-box; }
    html { scroll-behavior: smooth; }
    body { margin: 0; min-width: 320px; background: var(--bg); font-size: 14px; line-height: 1.5; -webkit-font-smoothing: antialiased; }
    button, select, textarea, input { font: inherit; letter-spacing: 0; }
    button { cursor: pointer; transition: background .15s, border-color .15s, opacity .15s; }
    button:focus-visible, select:focus-visible, textarea:focus-visible, a:focus-visible, input:focus-visible {
      outline: 2px solid var(--violet-pale); outline-offset: 3px;
    }
    button:disabled, select:disabled { opacity: .48; cursor: wait; }
    .shell { min-height: 100vh; display: grid; grid-template-columns: 224px minmax(0, 1fr); }
    aside { background: var(--side); border-right: 1px solid var(--line); padding: 34px 20px; position: sticky; top: 0; height: 100vh; }
    .brand { font-size: 29px; font-weight: 800; letter-spacing: -.05em; color: var(--text); }
    .brand::after { content: ""; display: inline-block; width: 7px; height: 7px; margin-left: 5px; border-radius: 50%; background: var(--mint); box-shadow: 0 0 16px #9cea71; }
    .local { color: var(--muted); font-size: 12px; margin-top: 4px; }
    nav { display: grid; gap: 5px; margin-top: 42px; }
    nav a { color: #bac2d5; text-decoration: none; padding: 11px 13px; border-radius: 11px; font-size: 14px; font-weight: 550; }
    nav a:hover, nav a:focus-visible { background: #27243f; color: var(--text); }
    nav a[aria-current="location"] { background: #28233f; color: var(--violet-pale); }
    .network-row { display:flex; align-items:center; justify-content:space-between; gap:12px; padding:12px 0; border-bottom:1px solid var(--line); overflow-wrap:anywhere; }
    #net-editor { margin-top:18px; } #net-editor .header-actions { margin:12px 0; }
    main { min-width: 0; padding-bottom: 28px; }
    header { min-height: 112px; padding: 26px clamp(20px, 4vw, 56px); display: flex; align-items: center; justify-content: space-between; gap: 20px; }
    h1,h2,h3 { margin: 0; letter-spacing: -.025em; }
    h1 { font-size: clamp(24px, 3vw, 32px); font-weight: 750; }
    h2 { font-size: 19px; font-weight: 730; }
    .header-actions { display: flex; gap: 9px; align-items: center; flex-wrap: wrap; }
    section {
      margin: 0 clamp(16px, 3.8vw, 55px) 20px; padding: clamp(22px, 2.8vw, 35px);
      border: 1px solid var(--line); border-radius: 19px; background: rgba(21,26,42,.93);
      box-shadow: 0 14px 45px rgba(0,0,0,.09); scroll-margin-top: 18px;
    }
    section:nth-of-type(even), section#status { background: var(--panel); border-color: var(--line); }
    .status-line { display: flex; align-items: center; gap: 11px; margin-top: 17px; font-weight: 680; font-size: 16px; }
    .dot { width: 10px; height: 10px; border-radius: 50%; background: #747d94; flex: 0 0 auto; }
    .dot.running { background: var(--mint); box-shadow: 0 0 0 4px rgba(181,250,137,.12),0 0 15px rgba(181,250,137,.6); }
    .facts { display: grid; grid-template-columns: repeat(3,minmax(0,1fr)); gap: 12px; margin-top: 23px; }
    .fact { border: 1px solid #333951; background: #0e1425ad; border-radius: 13px; padding: 15px 17px; min-width: 0; }
    .label { display: block; color: var(--muted); font-size: 12px; margin-bottom: 8px; }
    .value { display: block; font-weight: 690; font-size: 14px; overflow-wrap: anywhere; line-height: 1.35; }
    .primary,.secondary,.danger,.icon-button,.profile-button { border-radius: 11px; min-height: 40px; padding: 10px 16px; font-weight: 670; }
    .primary { color: #120c1b; background: var(--mint); border: 1px solid #b5fa89; }
    .primary:hover:not(:disabled) { background: #d2ffb7; }
    .secondary,.icon-button,.profile-button { background: #1a2235; color: var(--text); border: 1px solid #3c4660; }
    .secondary:hover:not(:disabled),.icon-button:hover:not(:disabled),.profile-button:hover:not(:disabled) { background: #28304a; border-color: var(--violet); }
    .danger { border: 1px solid #714252; background: #281a2a; color: #ffb6b9; }
    .danger:hover { background: #3e2436; }
`;

export const BEZ_DASHBOARD_HTML = String.raw`<!doctype html>
<html lang="ru">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Bez VPN</title>
<style>` + BEZ_WEB_BASE_CSS + String.raw`
[hidden]{display:none!important}
/* Product dashboard: outcome first, visual evidence before controls. */
:root{color-scheme:dark;--bg:#0b0d14;--glass:rgba(31,35,51,.72);--line:rgba(255,255,255,.12);--text:#f4f6fb;--muted:#9da7bd;--blue:#4b8dff;--green:#42d39a;--red:#ff8f86}
body{background:radial-gradient(900px 500px at 72% -10%,rgba(67,104,219,.28),transparent 65%),radial-gradient(700px 500px at 10% 100%,rgba(84,42,138,.18),transparent 70%),var(--bg)}
aside,section{background:var(--glass);border-color:var(--line);backdrop-filter:blur(24px) saturate(145%);-webkit-backdrop-filter:blur(24px) saturate(145%);box-shadow:0 18px 50px rgba(0,0,0,.18)}
aside{background:rgba(16,19,29,.7)}.brand{letter-spacing:-.08em}.brand::after{background:var(--green);box-shadow:0 0 16px rgba(66,211,154,.8)}
nav a[aria-current="page"]{background:rgba(75,141,255,.18);color:#c9dcff;border:1px solid rgba(75,141,255,.32)}
main{max-width:1460px}.dashboard-hero{position:relative;overflow:hidden;margin:0 clamp(16px,3.8vw,55px) 20px;padding:clamp(22px,3vw,38px);border:1px solid rgba(146,180,255,.28);border-radius:26px;background:linear-gradient(115deg,#18294c,#263d80 58%,#25325b);box-shadow:0 24px 60px rgba(15,35,91,.28)}
.dashboard-hero:after{content:"";position:absolute;inset:-70% -15% -70% 48%;background:repeating-radial-gradient(ellipse at right,transparent 0 14px,rgba(255,255,255,.18) 15px,transparent 16px);transform:rotate(-20deg);opacity:.28;pointer-events:none}
.hero-copy{position:relative;z-index:1;max-width:650px}.eyebrow{margin-bottom:8px;color:#b8d0ff;font-size:11px;font-weight:780;letter-spacing:.11em;text-transform:uppercase}.dashboard-hero h2{font-size:clamp(28px,4vw,48px);line-height:1.04;letter-spacing:-.055em}.dashboard-hero p{margin-top:9px;color:#d4def6;max-width:52ch}.hero-state{position:relative;z-index:1;display:flex;align-items:center;gap:8px;margin-top:22px;font-weight:720}.hero-state .dot{width:9px;height:9px;background:var(--green);box-shadow:0 0 14px var(--green)}
.route-map{position:relative;z-index:1;display:grid;grid-template-columns:1fr auto 1fr auto 1fr;align-items:center;gap:10px;margin-top:26px}.route-node{min-width:0;padding:13px 15px;border:1px solid rgba(255,255,255,.18);border-radius:17px;background:rgba(8,13,28,.26)}.route-node small{display:block;color:#aebde0;font-size:11px}.route-node strong{display:block;margin-top:4px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}.route-arrow{color:#a9c5ff;font-size:22px}
.signal-grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:10px;margin:16px clamp(16px,3.8vw,55px) 20px}.signal-card{padding:17px 18px;border:1px solid var(--line);border-radius:20px;background:var(--glass);box-shadow:0 14px 40px rgba(0,0,0,.14)}.signal-card .label{margin-bottom:6px}.signal-card strong{display:block;font-size:clamp(21px,2.4vw,32px);letter-spacing:-.05em}.signal-card em{display:block;margin-top:4px;color:var(--green);font-size:12px;font-style:normal;font-weight:700}
.visual-quality{display:grid;grid-template-columns:minmax(0,1.5fr) minmax(220px,.8fr);gap:14px}.visual-chart{min-height:180px;padding:17px;border:1px solid var(--line);border-radius:20px;background:rgba(11,15,28,.38)}.visual-chart h3{font-size:15px}.visual-chart svg{display:block;width:100%;height:130px;margin-top:10px;overflow:visible}.chart-grid{stroke:rgba(255,255,255,.1);stroke-width:1}.chart-line{fill:none;stroke:var(--blue);stroke-width:3;stroke-linecap:round;stroke-linejoin:round}.chart-area{fill:url(#bez-chart-fill);opacity:.32}.chart-point{fill:var(--blue);stroke:#dbe7ff;stroke-width:2}.quality-legend{display:flex;justify-content:space-between;margin-top:3px;color:var(--muted);font-size:11px}
.scenario-grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:10px;margin-top:12px}.scenario{padding:14px;border:1px solid var(--line);border-radius:17px;background:rgba(255,255,255,.04)}.scenario strong{display:block;font-size:13px}.scenario span{display:block;margin-top:5px;color:var(--muted);font-size:12px}.scenario .scenario-state{color:var(--green);font-weight:700}
#dashboard section{background:transparent;border:0;box-shadow:none;padding:0}.dashboard-content{margin:0 clamp(16px,3.8vw,55px)}.dashboard-content section{margin:0 0 20px}.dashboard-content section .section-heading{margin-bottom:12px}
@media(max-width:780px){.route-map{grid-template-columns:1fr;gap:6px}.route-arrow{transform:rotate(90deg);justify-self:center}.signal-grid,.scenario-grid,.visual-quality{grid-template-columns:1fr 1fr}.visual-quality>:first-child{grid-column:1/-1}}
@media(max-width:520px){.signal-grid,.scenario-grid{grid-template-columns:1fr}.dashboard-hero h2{font-size:32px}.route-map{margin-top:19px}}
.shell{grid-template-columns:224px minmax(0,1fr)}
nav a[aria-current="page"]{background:var(--selected);color:var(--violet-pale)}
.header-version{font-size:13px;color:var(--muted);font-weight:650}
.section-heading{display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap}
.actions{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-top:12px}
.actions button[aria-pressed="true"]{border-color:var(--violet);background:var(--selected);color:var(--violet-pale)}
.hint,.notice{font-size:13px;color:var(--muted);margin:10px 0 0}
.notice.error{color:#ffb6b9}
.quality-grid{display:grid;grid-template-columns:1fr 1fr;gap:12px;margin:14px 0}
.quality-value{font-weight:720;font-size:28px;font-variant-numeric:tabular-nums;letter-spacing:-.04em}
.quality-value small{font-size:12px;color:var(--muted);font-weight:500;letter-spacing:0}
.table-wrap{overflow:auto;margin-top:16px}
table{border-collapse:collapse;width:100%;min-width:400px;text-align:left}
td,th{padding:10px 8px;border-bottom:1px solid var(--line);font-size:13px;overflow-wrap:anywhere}
th{color:var(--muted);font-size:12px}
.active-route{color:var(--mint)}
#desktop-menu .action-group{border-top:1px solid var(--line);padding:15px 0}
#desktop-menu .action-group:first-child{border:0;padding-top:0}
#desktop-menu .action-group h3{font-size:14px}
input{min-width:0;max-width:100%;border:1px solid var(--line);border-radius:9px;background:var(--field);color:var(--text);padding:10px 12px}
#route-address{flex:1;min-width:160px}
#pac-url{width:min(100%,410px)}
#pac-warning{color:#efc984}
a.details{color:var(--violet-pale);font-size:13px}
pre{white-space:pre-wrap;overflow-wrap:anywhere;color:var(--muted);font-size:12px}
@media(max-width:700px){.shell{display:block}aside{height:auto;position:static;padding:16px;border-right:0;border-bottom:1px solid var(--line)}nav{display:flex;margin-top:12px;gap:5px;flex-wrap:wrap}header{min-height:74px;padding:18px}section{padding:18px;margin:0 12px 14px}.facts{grid-template-columns:1fr 1fr;gap:8px;margin-top:14px}.fact{padding:12px}.quality-value{font-size:23px}}
</style></head>
<body><div class="shell">
<aside><div class="brand">BEZ</div><div class="local" id="client-label">Локальный клиент</div>
<nav aria-label="Разделы Bez"><a href="#dashboard" data-view="dashboard">Дашборд</a><a href="#settings" data-view="settings">Настройки</a><a href="/advanced">Все настройки и графики ↗</a></nav></aside>
<main><header><h1 id="page-title">Дашборд</h1><span id="client-version" class="header-version"></span></header>
${BEZ_SUPPORT_BANNER_HTML}
<div id="dashboard" data-page>
<div class="dashboard-hero"><div class="hero-copy"><div class="eyebrow">Главный экран · маршрут</div><h2 id="hero-title">Интернет через лучший маршрут</h2><p id="hero-subtitle">Показываем, где сейчас проходит трафик и насколько стабильно он работает.</p><div class="hero-state"><span id="status-dot" class="dot"></span><span id="status-text" role="status">Загрузка…</span></div></div><div class="route-map" aria-label="Цепочка подключения"><div class="route-node"><small>Устройство</small><strong>Это устройство</strong></div><span class="route-arrow">→</span><div class="route-node"><small>Выход</small><strong id="fact-endpoint">—</strong></div><span class="route-arrow">→</span><div class="route-node"><small>Интернет</small><strong id="hero-destination">Доступ проверяется</strong></div></div></div>
<div class="signal-grid"><div class="signal-card"><span class="label">Профиль маршрута</span><strong id="fact-profile">—</strong><em id="profile-signal">Автоматический выбор</em></div><div class="signal-card"><span class="label">Область подключения</span><strong id="fact-scope">—</strong><em>Текущее состояние</em></div><div class="signal-card"><span class="label">Задержка</span><strong id="quality-latency">—</strong><em id="latency-signal">Ждём замер</em></div><div class="signal-card"><span class="label">Скорость</span><strong id="quality-speed">—</strong><em id="speed-signal">Ждём замер</em></div></div>
<div class="dashboard-content"><section id="status"><div class="actions"><button class="primary" id="quick-setup" disabled>Проверить и улучшить</button><button class="secondary" id="check-refresh">Обновить</button></div><p class="notice" id="quick-notice" role="status"></p><div id="quick-results"></div></section>
<section id="quality"><div class="section-heading"><h2>Стабильность маршрута</h2><a class="details" id="history-link" hidden href="/advanced">Открыть все графики ↗</a></div><div class="visual-quality"><div class="visual-chart"><h3>Задержка за последние проверки</h3><svg id="latency-chart" viewBox="0 0 640 150" role="img" aria-label="График задержки"><defs><linearGradient id="bez-chart-fill" x1="0" x2="0" y1="0" y2="1"><stop offset="0" stop-color="#4b8dff" stop-opacity=".7"/><stop offset="1" stop-color="#4b8dff" stop-opacity="0"/></linearGradient></defs><path class="chart-grid" d="M0 25H640M0 75H640M0 125H640"/><path id="latency-area" class="chart-area" d=""/><path id="latency-line" class="chart-line" d=""/><g id="latency-points"></g></svg><div class="quality-legend"><span>Недавние проверки</span><span id="quality-hint">Нет сохранённых замеров</span></div></div><div class="visual-chart"><h3>Скорость маршрута</h3><svg id="speed-chart" viewBox="0 0 640 150" role="img" aria-label="График скорости"><defs><linearGradient id="bez-speed-fill" x1="0" x2="0" y1="0" y2="1"><stop offset="0" stop-color="#65d6b0" stop-opacity=".72"/><stop offset="1" stop-color="#65d6b0" stop-opacity="0"/></linearGradient></defs><path class="chart-grid" d="M0 25H640M0 75H640M0 125H640"/><path id="speed-area" class="chart-area speed-area" d=""/><path id="speed-line" class="chart-line speed-line" d=""/><g id="speed-points"></g></svg><div class="quality-legend"><span>Последние замеры</span><span id="speed-quality-hint">Нет сохранённых замеров</span></div></div><div class="visual-chart"><h3>Маршруты</h3><div class="scenario-grid"><div class="scenario"><strong id="route-count">—</strong><span>кандидатов видно</span></div><div class="scenario"><strong id="route-working">—</strong><span>работают сейчас</span></div><div class="scenario"><strong id="route-active">—</strong><span>выбран активным</span></div></div><div class="table-wrap"><table><thead><tr><th>Маршрут</th><th>Статус</th></tr></thead><tbody id="route-table"></tbody></table></div></div></div></section>
<section aria-label="Сценарии первого открытия"><div class="section-heading"><h2>Что можно сделать сейчас</h2></div><div class="scenario-grid"><div class="scenario"><strong>Нужен интернет</strong><span>Проверить рабочий выход</span><span class="scenario-state">→ Проверить и улучшить</span></div><div class="scenario"><strong>Стало медленно</strong><span>Сравнить задержку маршрутов</span><span class="scenario-state">→ Смотреть график</span></div><div class="scenario"><strong>Сайт не открывается</strong><span>Проверить путь до домена</span><span class="scenario-state">→ Настройки</span></div></div></section></div>
</div>
<div id="settings" data-page hidden><section><h2>Подключение и маршрутизация</h2><div id="desktop-menu"></div><p class="notice" id="notice" role="status"></p></section>
<section id="browser-recovery-section" hidden><h2>Недоступные сайты в Chrome</h2><p class="hint">Установите расширение Bez в Chrome и разрешите ему доступ к сайтам. Связь с клиентом настраивается здесь.</p><div class="actions"><button class="secondary" id="browser-link" disabled>Подключить Chrome</button></div><p class="notice" id="browser-registration-status" role="status"></p><div id="browser-heal-controls"><label><input type="checkbox" id="browser-heal-toggle" disabled> Пробовать недоступные сайты через VPN</label><p class="hint">Работает в профиле Smart. При выключении временные правила удаляются.</p></div><p class="notice" id="browser-recovery-status" role="status"></p><p class="notice" id="browser-recovery-notice" role="status"></p></section>
<section><h2>Как открывается сайт?</h2><div class="actions"><input id="route-address" placeholder="chatgpt.com"><button class="primary" id="route-check">Проверить</button></div><p class="notice" id="route-result" role="status"></p><pre id="route-details" hidden></pre></section></div>
<div id="advanced" data-page hidden>
${BEZ_SUPPORT_HTML}
<section><h2>Системный прокси и PAC</h2><div class="facts"><div class="fact"><span class="label">HTTP</span><span class="value" id="fact-http">—</span></div><div class="fact"><span class="label">SOCKS</span><span class="value" id="fact-socks">—</span></div><div class="fact"><span class="label">PAC / WPAD</span><span class="value" id="fact-pac">—</span></div></div>
<p class="notice" id="pac-warning" hidden>Конфликт: PAC или WPAD может перенаправлять браузер в обход выбранного системного прокси.</p>
<p class="hint">PAC нужен только приложению, которое требует URL автоматического прокси. Маршрутизация выполняется Xray.</p>
<div class="actions"><input id="pac-url" readonly value="http://127.0.0.1:28110/proxy.pac"><button class="secondary" id="pac-copy">Копировать PAC</button></div><p class="notice" id="pac-notice" role="status"></p></section>
<section id="wsl-section" hidden><h2>WSL</h2><p class="hint">Наследование HTTP-прокси и DNS Windows. Собственный туннель в Linux не нужен.</p><div class="actions"><button class="secondary" id="wsl-toggle">Включить для WSL</button><button class="secondary" id="wsl-restore" hidden>Отменить незавершённую настройку</button></div><p class="notice" id="wsl-status" role="status"></p><p class="notice" id="wsl-notice" role="status"></p><p class="hint">Для команды с явным HTTP и SOCKS: <code>bez wsl run Ubuntu codex</code>. Рабочие дистрибутивы автоматически не перезапускаются.</p></section>
<section><h2>Дополнительные настройки</h2><button class="secondary" id="hosts-preview">Предпросмотр hosts</button><pre id="hosts-preview-output" hidden></pre><p class="hint" id="details-hint">Отображаются только функции, доступные этому клиенту.</p><a class="details" id="details-link" hidden>Дополнительные сетевые настройки ↗</a></section>
</div>
</main></div>
<script>
"use strict";
let csrf="__BEZ_CSRF__", current=null, busy=false, refreshing=false;
const $=id=>document.getElementById(id);
const connectionNames={off:"Выключено",local:"Local",global:"Global",vpn:"VPN","smart-dns":"Smart DNS",unknown:"Не определено"};
const profileNames={smart:"Smart",full:"Full","except-ru":"Кроме РФ",custom:"Мои правила"};
${BEZ_PLATFORM_UI_JS}
function showNotice(id,text,error=false){$(id).textContent=text||"";$(id).classList.toggle("error",!!error)}
${BEZ_CONFIRMATION_JS}
async function request(path,body){
  for(let i=0;i<2;i++){
    const response=await fetch(path,body===undefined?{cache:"no-store"}:{method:"POST",headers:{"Content-Type":"application/json","X-Bez-CSRF":csrf},body:JSON.stringify(body)});
    const data=await response.json();
    if(body!==undefined&&i===0&&response.status===403&&data.code==="csrf_mismatch"){
      const session=await fetch("/api/v1/session",{cache:"no-store"});
      if(!session.ok)throw Error("Сессия Bez недоступна");
      csrf=(await session.json()).csrfToken;
      continue;
    }
    if (bezConfirmable(path,body,response,data)) {
      if (await bezConfirmWarning(data)) return request(path,{...body,confirmation:data.confirmation});
      throw new Error("Действие отменено, прежние настройки сохранены.");
    }
    if(!response.ok)throw Error(data.error||"Команда не выполнена");
    return data;
  }
}
function showPage(){
  const view=["dashboard","settings","advanced"].includes(location.hash.slice(1))?location.hash.slice(1):"dashboard";
  document.querySelectorAll("[data-page]").forEach(el=>{el.hidden=el.id!==view});
  document.querySelectorAll("[data-view]").forEach(el=>{el.getAttribute("data-view")===view?el.setAttribute("aria-current","page"):el.removeAttribute("aria-current")});
  $("page-title").textContent=({dashboard:"Дашборд",settings:"Настройки",advanced:"Расширенные настройки"})[view];
}
function setBusy(value){busy=value;if(current){renderWsl(current);renderBrowserRecovery(current)}$("quick-setup").disabled=busy||!current;$("route-check").disabled=busy||!current;if(current)renderMenu(current.menu||[],$("desktop-menu"))}
function rowElement(tag,cls,text){const e=document.createElement(tag);if(cls)e.className=cls;if(text!==undefined)e.textContent=text;return e}
function renderWsl(state){
  const allowed=(state.capabilities?.actions||[]).includes("wsl-integration");
  $("wsl-section").hidden=!allowed;if(!allowed)return;
  const wsl=state.wsl||{};const enabled=!!wsl.enabled;
  $("wsl-toggle").textContent=enabled?"Вернуть прежние настройки":wsl.status==="pending_apply"?"Завершить настройку":wsl.status==="configured_elsewhere"?"Управлять через Bez":"Включить для WSL";
  $("wsl-toggle").disabled=busy||["changed_elsewhere","snapshot_unavailable","interactive_user_required"].includes(wsl.status);
  $("wsl-restore").hidden=wsl.status!=="pending_apply"||!wsl.canRestore;$("wsl-restore").disabled=busy;
  $("wsl-toggle").setAttribute("aria-pressed",String(enabled));
  const labels={pending_apply:"Настройка прервалась до применения. Можно завершить её или оставить прежние настройки.",configured:"Настройки сохранены",configured_elsewhere:"Наследование настроено вне Bez",off:"Наследование выключено",changed_elsewhere:"Настройки изменены вне Bez. Сохранённая копия доступна для восстановления.",snapshot_unavailable:"Не удалось прочитать сохранённые настройки",interactive_user_required:"Откройте Bez в своей сессии Windows"};
  showNotice("wsl-status",(labels[wsl.status]||"Статус неизвестен")+(wsl.restartRequired?" После изменения настроек может потребоваться перезапуск WSL. Сначала сохраните работу.":""),["changed_elsewhere","snapshot_unavailable"].includes(wsl.status));
}
function browserRecoveryView(data,inProgress){
  const actions=data.capabilities?.actions||[], host=data.browserRecovery||{};
  const canRegister=actions.includes("browser-integration"), canHeal=actions.includes("heal");
  const registrationKnown=typeof host.registered==="boolean"&&typeof host.managed==="boolean";
  const linked=registrationKnown&&host.registered&&host.managed;
  const foreign=registrationKnown&&host.registered&&!host.managed;
  const enabled=typeof host.enabled==="boolean"?host.enabled:null;
  let registrationStatus=!registrationKnown?"Не удалось прочитать связь с Chrome.":foreign?"В Chrome уже есть другая регистрация Bez.":linked?"Связь с клиентом настроена.":"Chrome ещё не связан с клиентом.";
  let status=!host.supported?"Восстановление сайтов пока доступно на macOS.":enabled===null?"Не удалось прочитать настройку восстановления.":!enabled?"Восстановление выключено.":"Восстановление включено в Bez.";
  if(host.supported&&enabled===true){
    if(!linked)status+=" Подключите Chrome к клиенту.";
    else if(data.routing?.mode!=="smart")status+=" Выберите профиль Smart.";
    else if(!data.running||!["global","vpn","smart-dns"].includes(data.connection))status+=" Для запросов браузера выберите Global, VPN или Smart DNS.";
  }
  return {visible:canRegister||canHeal,recoveryVisible:host.supported===true,enabled,linked,registrationStatus,status,
    registrationLabel:linked?"Отключить связь":"Подключить Chrome",
    registrationDisabled:inProgress||!canRegister||!registrationKnown||foreign,
    toggleDisabled:inProgress||!canHeal||enabled===null||(!enabled&&!linked)};
}
function renderBrowserRecovery(data){
  const view=browserRecoveryView(data,busy);
  $("browser-recovery-section").hidden=!view.visible;
  if(!view.visible)return;
  $("browser-link").textContent=view.registrationLabel;
  $("browser-link").disabled=view.registrationDisabled;
  $("browser-link").setAttribute("aria-pressed",String(view.linked));
  $("browser-registration-status").textContent=view.registrationStatus;
  $("browser-heal-controls").hidden=!view.recoveryVisible;
  $("browser-heal-toggle").checked=view.enabled===true;
  $("browser-heal-toggle").indeterminate=view.enabled===null;
  $("browser-heal-toggle").disabled=view.toggleDisabled;
  $("browser-recovery-status").textContent=view.status;
}
async function changeBrowserRecovery(action,value){
  if(busy||!current)return;
  setBusy(true);showNotice("browser-recovery-notice","Сохраняем настройку…");
  try{
    const data=await request("/api/v1/actions",{action,value});
    if(data.ok===false)throw Error(data.error||"Не удалось сохранить настройку");
    if(data.state)render(data.state);
    const observed=data.state?.browserRecovery||{};
    let message="Команда выполнена; состояние пока неизвестно.", uncertain=true;
    if(action==="browser-integration"&&typeof observed.registered==="boolean"&&typeof observed.managed==="boolean"){
      message=observed.registered&&observed.managed?"Связь с клиентом настроена. Разрешите расширение Bez в Chrome.":!observed.registered?"Связь с Chrome отключена.":"В Chrome есть другая регистрация Bez.";
      uncertain=observed.registered&&!observed.managed;
    }else if(action==="heal"&&typeof observed.enabled==="boolean"){
      message=observed.enabled?"Восстановление включено в Bez.":"Восстановление выключено.";uncertain=false;
    }
    showNotice("browser-recovery-notice",message,uncertain);
  }catch(error){showNotice("browser-recovery-notice",error.message,true)}
  finally{setBusy(false);await refresh()}
}
$("browser-link").addEventListener("click",()=>changeBrowserRecovery("browser-integration",!browserRecoveryView(current||{},busy).linked));
$("browser-heal-toggle").addEventListener("change",event=>changeBrowserRecovery("heal",event.target.checked));
function renderMenu(nodes,parent){
  parent.textContent="";
  for(const node of nodes){
    if(node.kind==="status"||node.kind==="separator"||node.local)continue;
    if(node.kind==="submenu"){
      if(!node.children||!node.children.length)continue;
      const group=rowElement("div","action-group");group.append(rowElement("h3","",node.label));
      const actions=rowElement("div","actions");renderMenu(node.children,actions);group.append(actions);parent.append(group);continue;
    }
    const b=rowElement("button",node.payload&&node.payload.action==="off"?"danger":"secondary",node.label);
    b.disabled=busy||!node.enabled;b.setAttribute("aria-pressed",String(!!node.checked));
    b.addEventListener("click",()=>executeAction(node.payload));parent.append(b);
  }
}
async function changeWsl(value){
  if(busy||!current)return;
  setBusy(true);showNotice("wsl-notice","Сохраняем настройки WSL…");
  try{
    const data=await request("/api/v1/actions",{action:"wsl-integration",value});
    if(data.ok===false)throw Error(data.error||data.detail||"Не удалось изменить настройки WSL");
    showNotice("wsl-notice",data.changed?"Настройки WSL сохранены.":"Настройки WSL уже в выбранном состоянии.");
    if(data.state)render(data.state);
  }catch(error){showNotice("wsl-notice",error.message,true)}
  finally{setBusy(false);await refresh()}
}
$("wsl-toggle").addEventListener("click",()=>changeWsl(!current?.wsl?.enabled));
$("wsl-restore").addEventListener("click",()=>changeWsl(false));
async function executeAction(payload){
  if(busy)return;setBusy(true);
  try{
    const data=await request("/api/v1/actions",payload);
    const message=data.message||data.detail||(data.operation?"Операция запущена":"Готово");
    showNotice("notice",message,data.ok===false);
    if(data.state)render(data.state);
    if(data.checks)renderChecks(data.checks);
  }catch(e){showNotice("notice",e.message,true)}
  finally{setBusy(false);await refresh()}
}
function num(value,unit){return typeof value==="number"&&Number.isFinite(value)&&value>=0?value.toLocaleString("ru-RU",{maximumFractionDigits:1})+" "+unit:"нет замера"}
function renderLatencyChart(routes){
  const measured=routes.filter(x=>Number.isFinite(x.latencyMs)).slice(0,12);
  const line=$("latency-line"),area=$("latency-area"),points=$("latency-points");
  if(!measured.length){line.setAttribute("d","");area.setAttribute("d","");points.textContent="";return}
  const values=measured.map(x=>Math.max(0,Number(x.latencyMs))), max=Math.max(...values,100), min=Math.min(...values), span=Math.max(1,max-min);
  const coords=values.map((value,index)=>{const x=18+(index*Math.max(1,604/(values.length-1||1)));const y=126-((value-min)/span)*92;return [x,y]});
  const path=coords.map(([x,y],index)=>(index?"L":"M")+x.toFixed(1)+" "+y.toFixed(1)).join(" ");
  line.setAttribute("d",path);area.setAttribute("d",path+" L "+coords.at(-1)[0].toFixed(1)+" 130 L "+coords[0][0].toFixed(1)+" 130 Z");
  points.innerHTML=coords.map(([x,y],index)=>'<circle class="chart-point" cx="'+x.toFixed(1)+'" cy="'+y.toFixed(1)+'" r="4"><title>'+Math.round(values[index])+' мс</title></circle>').join("");
}
function renderSpeedChart(routes){
  const measured=routes.filter(x=>Number.isFinite(x.speedMbps)).slice(0,12);
  const line=$("speed-line"),area=$("speed-area"),points=$("speed-points");
  if(!measured.length){line.setAttribute("d","");area.setAttribute("d","");points.textContent="";return}
  const values=measured.map(x=>Math.max(0,Number(x.speedMbps))), max=Math.max(...values,1), coords=values.map((value,index)=>{const x=18+(index*Math.max(1,604/(values.length-1||1)));const y=126-(value/max)*92;return [x,y]});
  const path=coords.map(([x,y],index)=>(index?"L":"M")+x.toFixed(1)+" "+y.toFixed(1)).join(" ");
  line.setAttribute("d",path);area.setAttribute("d",path+" L "+coords.at(-1)[0].toFixed(1)+" 130 L "+coords[0][0].toFixed(1)+" 130 Z");
  points.innerHTML=coords.map(([x,y],index)=>'<circle class="chart-point speed-point" cx="'+x.toFixed(1)+'" cy="'+y.toFixed(1)+'" r="4"><title>'+values[index].toLocaleString("ru-RU",{maximumFractionDigits:1})+' Мбит/с</title></circle>').join("");
}
function render(data){
  renderSupport(data.support);
  renderConnectionProblem(data.connectionCheck);
  if(!data||!data.capabilities||!data.routing)return;
  applyDesktopCapabilities(data);
  current=data;csrf=data.csrfToken||csrf;renderWsl(data);renderBrowserRecovery(data);
  $("client-version").textContent="Bez "+(data.clientVersion||"");
  $("status-dot").classList.toggle("running",!!data.running&&data.proxyDiagnostics?.conflict!==true);
  $("status-text").textContent=data.statusLabel||"Состояние неизвестно";
  $("fact-profile").textContent=profileNames[data.routing.mode]||data.routing.mode||"—";
  $("fact-scope").textContent=(connectionNames[data.connection]||data.connection||"—")+(data.transport?" / "+data.transport.toUpperCase():"");
  $("fact-endpoint").textContent=data.endpoint?.active||data.endpoint?.selectionLabel||data.endpoint?.selected||"Не определён";
  const candidates=data.endpoint?.candidates||[], active=candidates.find(x=>x.id===data.endpoint?.active);
  $("quality-latency").textContent=active?num(active.latencyMs,"мс"):"нет замера";
  $("quality-speed").textContent=active?num(active.speedMbps,"Мбит/с"):"нет замера";
  $("profile-signal").textContent=data.routing.mode==="smart"?"Автоматический выбор":"Выбран вручную";
  $("latency-signal").textContent=active&&Number.isFinite(active.latencyMs)?"Последний замер":"Нужна проверка";
  $("speed-signal").textContent=active&&Number.isFinite(active.speedMbps)?"Последний замер":"Нужна проверка";
  $("hero-destination").textContent=!data.running?"Подключение выключено":active?.reachable===true?"Маршрут ответил при проверке":active?.reachable===false?"Маршрут требует проверки":"Прокси запущен, проверка ожидается";
  $("quality-hint").textContent=candidates.some(x=>Number.isFinite(x.latencyMs)||Number.isFinite(x.speedMbps))?"Последние сохранённые локальные измерения.":"Нет сохранённых замеров на этом клиенте.";
  $("speed-quality-hint").textContent=candidates.some(x=>Number.isFinite(x.speedMbps))?"Фактическая скорость выбранных выходов.":"Нет сохранённых замеров скорости.";
  $("route-count").textContent=String(candidates.length);
  $("route-working").textContent=String(candidates.filter(x=>x.reachable===true).length);
  $("route-active").textContent=active?.id||"—";
  renderLatencyChart(candidates);
  renderSpeedChart(candidates);
  $("route-table").textContent="";
  for(const route of candidates){
    const tr=rowElement("tr",route.id===data.endpoint?.active?"active-route":"");
    for(const v of [route.id,route.id===data.endpoint?.active?"Активен":route.reachable===true?"Доступен":route.reachable===false?"Не отвечает":"Нет данных"])tr.append(rowElement("td","",v));
    $("route-table").append(tr);
  }
  $("fact-http").textContent=data.proxy?.http||"—";$("fact-socks").textContent=data.proxy?.socks||"—";
  const d=data.proxyDiagnostics||{},pac={off:"PAC выключен",bez:"PAC Bez",external:"Сторонний PAC",unknown:"PAC неизвестен"}[d.pac]||"PAC неизвестен";
  $("fact-pac").textContent=pac+" / WPAD "+(d.wpad===true?"вкл.":d.wpad===false?"выкл.":"неизвестно");
  $("pac-warning").hidden=d.conflict!==true;
  const details=typeof data.detailsUrl==="string"&&data.detailsUrl.startsWith("/advanced")?data.detailsUrl:null;
  $("details-link").hidden=!details;$("history-link").hidden=!details;
  if(details)$("details-link").href=details;
  renderMenu(data.menu||[],$("desktop-menu"));$("quick-setup").disabled=busy;$("route-check").disabled=busy;
}
function renderChecks(checks){
  $("quick-results").textContent="";
  for(const c of checks||[]){
    if(c.id&&typeof c.reachable==="boolean"){
      const path=c.path==="xray"?"через Xray":c.path==="process-default"?"прокси процесса по умолчанию":c.path||"";
      const result=c.classification==="forbidden"?"HTTP 403: отказ сервера":c.classification==="no_http_response"?"Нет HTTP-ответа":c.reachable?"Ожидаемый ответ":"Неожиданный HTTP-ответ";
      $("quick-results").append(rowElement("p","hint",c.id+(path?" · "+path:"")+": "+result+" · HTTP "+(c.httpCode||"—")));
    }
    else if(c.groups)for(const g of c.groups)$("quick-results").append(rowElement("p","hint",g.group+": "+(g.state==="ok"?"ответил":"не подтверждён")+" · "+num(g.latencyMs,"мс")));
  }
}
async function refresh(){
  if(busy||refreshing)return;refreshing=true;
  try{render(await request("/api/v1/state"))}catch(e){showNotice("quick-notice",e.message,true)}
  finally{refreshing=false}
}
$("quick-setup").addEventListener("click",async()=>{
  if(busy||!current)return;setBusy(true);showNotice("quick-notice","Проверяем подключение…");$("quick-results").textContent="";
  try{
    const id=crypto.randomUUID();
    const result=await request("/api/quick-setup",{requestId:id});
    showNotice("quick-notice",result.message||"Проверка завершена",!["healthy","repaired","switched"].includes(result.outcome));
    renderChecks(result.checks);
  }catch(e){showNotice("quick-notice",e.message,true)}finally{setBusy(false);await refresh()}
});
$("check-refresh").addEventListener("click",refresh);
$("route-check").addEventListener("click",async()=>{
  if(busy)return;let hostname;
  try{const value=$("route-address").value.trim();if(!value)throw Error();hostname=new URL(value.includes("://")?value:"https://"+value).hostname}catch{showNotice("route-result","Введите адрес сайта",true);return}
  setBusy(true);
  try{
    const result=await request("/api/v1/actions",{action:"route-check",value:hostname});
    const r=result.result||result;
    showNotice("route-result",r.route?("Правила текущего профиля: "+r.route+(r.target?" · "+r.target:"")):"Локальная проверка завершена");
    $("route-details").hidden=false;$("route-details").textContent=JSON.stringify(r.measurements||r,null,2);
  }catch(e){showNotice("route-result",e.message,true)}finally{setBusy(false);await refresh()}
});
$("pac-copy").addEventListener("click",async()=>{try{await navigator.clipboard.writeText($("pac-url").value);showNotice("pac-notice","Скопировано")}catch{ $("pac-url").select();showNotice("pac-notice","Скопируйте выделенный адрес")}});
$("hosts-preview").addEventListener("click",async()=>{try{const r=await request("/api/hosts-preview");$("hosts-preview-output").hidden=false;$("hosts-preview-output").textContent=typeof r==="string"?r:JSON.stringify(r,null,2)}catch(e){$("hosts-preview-output").hidden=false;$("hosts-preview-output").textContent=e.message}});
${BEZ_SUPPORT_JS}
window.addEventListener("hashchange",showPage);showPage();refresh();setInterval(refresh,4000);
</script></body></html>`;
