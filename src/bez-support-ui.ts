/** Identical consent controls and visible stop button on both desktop clients. */
export const BEZ_SUPPORT_BANNER_HTML = String.raw`<div id="connection-problem" hidden style="padding:12px;margin:8px 18px;border:1px solid #d9636b;border-radius:10px" role="alert"></div>`+String.raw`<div id="support-active-banner" hidden style="padding:12px;margin:8px 18px;border:1px solid #bd9435;border-radius:10px" role="status">Удалённая помощь включена <span id="support-banner-time"></span>. <button type="button" class="secondary" id="support-stop">Отключить помощь</button></div>`;
export const BEZ_SUPPORT_HTML = String.raw`<section id="support-settings"><h2>Телеметрия и удалённая помощь</h2>
<p class="hint">Телеметрия передаёт версию Bez, режим подключения и результаты сетевых проверок. История сайтов, содержимое файлов и ключи доступа не передаются.</p>
<div class="actions"><button type="button" class="secondary" id="support-telemetry">Телеметрия</button><span id="support-telemetry-state" role="status"></span></div>
<p class="hint">На один час можно разрешить администратору проверять подключение и менять настройки VPN Bez на этом устройстве. Доступ прекращается после отключения помощи или перезапуска Bez.</p>
<div class="actions"><button type="button" class="secondary" id="support-enable">Разрешить помощь на 1 час</button><span id="support-state" role="status"></span></div>
<p class="hint" id="support-last-action"></p><p class="notice" id="support-notice" role="status"></p></section>`;
export const BEZ_SUPPORT_JS = String.raw`
let bezSupportView=null;
/** One sentence about why the connection is not working, until it works again. */
function renderConnectionProblem(check){
  const text=(check&&check.message)||"";
  const box=document.getElementById("connection-problem");
  if(box.textContent!==text)box.textContent=text;
  box.hidden=!text;
}
function renderSupport(settings){
  if(!settings)return;
  bezSupportView=settings;
  const el=id=>document.getElementById(id);
  el("support-telemetry").textContent=settings.telemetryEnabled?"Выключить телеметрию":"Включить телеметрию";
  el("support-telemetry").setAttribute("aria-pressed",String(!!settings.telemetryEnabled));
  el("support-telemetry-state").textContent=settings.telemetryEnabled?"Включена":"Выключена";
  el("support-enable").textContent=settings.supportEnabled?"Отключить помощь":"Разрешить помощь на 1 час";
  const until=settings.consentUntil?new Date(settings.consentUntil).toLocaleTimeString([],{hour:"2-digit",minute:"2-digit"}):"";
  el("support-state").textContent=settings.supportEnabled?"Разрешена до "+until:"Выключена";
  el("support-active-banner").hidden=!settings.supportEnabled;
  el("support-banner-time").textContent=until?"до "+until:"";
  const last=settings.lastAction;
  el("support-last-action").textContent=last?"Последнее действие: "+last.action+" ("+last.status+")":"";
}
async function setSupportSetting(body){
  const output=document.getElementById("support-notice");
  try{
    const data=await request("/api/support-settings",body);
    renderSupport(data.support||(data.state&&data.state.support)||(data.status&&data.status.support));
    output.textContent=data.message||"Настройка сохранена";
    refresh();
  }catch(error){output.textContent=error.message}
}
document.getElementById("support-telemetry").addEventListener("click",()=>{if(bezSupportView)setSupportSetting({telemetryEnabled:!bezSupportView.telemetryEnabled})});
document.getElementById("support-enable").addEventListener("click",()=>{
  if(!bezSupportView)return;
  if(!bezSupportView.supportEnabled&&!window.confirm("Разрешить администратору проверять подключение и менять настройки VPN Bez в течение одного часа?"))return;
  setSupportSetting({supportEnabled:!bezSupportView.supportEnabled});
});
document.getElementById("support-stop").addEventListener("click",()=>setSupportSetting({supportEnabled:false}));
`;
