/** Shared native desktop controls for selective Smart routing through Tailscale. */
export const macosTailscaleSmartHtml = String.raw`<section id="tailscale-smart">
  <div class="section-bar"><h2>Smart через Tailscale</h2><strong id="tailscale-smart-state">Проверка не выполнена</strong></div>
  <p class="hint">Smart-домены из серверной политики используют Tailnet-шлюз. Остальные сайты используют текущее подключение.</p>
  <p class="hint">Шлюз применяет серверные правила Smart. Локальные настройки удержания IP и защиты групп не управляют выходом шлюза. Индивидуальные правила сайтов к шлюзу не передаются.</p>
  <div class="tailscale-smart-facts"><span id="tailscale-smart-gateway">Шлюз неизвестен</span><span id="tailscale-smart-connection">Тип соединения неизвестен</span><span id="tailscale-smart-domain-count"></span></div>
  <details><summary id="tailscale-smart-domain-title">Домены серверной Smart-политики</summary><p id="tailscale-smart-domains" class="hint"></p></details>
  <p id="tailscale-smart-blockers" class="notice"></p>
  <div class="smart-actions">
    <button id="tailscale-smart-plan" type="button" class="secondary">Проверить</button>
    <button id="tailscale-smart-apply" type="button" class="primary" disabled>Включить Smart через Tailscale</button>
    <button id="tailscale-smart-restore" type="button" class="secondary" disabled>Выключить</button>
  </div>
  <p id="tailscale-smart-notice" class="notice" role="status"></p>
</section>`;

export const macosTailscaleSmartCss = String.raw`
    .tailscale-smart-facts { display:flex; flex-wrap:wrap; gap:8px 18px; font-size:13px; margin:12px 0; }
    #tailscale-smart-state { font-size:13px; }
    #tailscale-smart-domains { overflow-wrap:anywhere; }
    #tailscale-smart details { margin:10px 0; }
`;

export const macosTailscaleSmartJs = String.raw`
const tailscaleSmartView={data:null,busy:false,loading:false};
const tailscaleSmartEl=id=>document.getElementById(id);
function tailscaleSmartButtons() {
  const view=tailscaleSmartView, data=view.data;
  tailscaleSmartEl("tailscale-smart-plan").disabled=view.busy||view.loading;
  tailscaleSmartEl("tailscale-smart-apply").disabled=view.busy||view.loading||data?.plan?.ready!==true||data?.active===true;
  tailscaleSmartEl("tailscale-smart-restore").disabled=view.busy||view.loading||!data?.configured;
}
function renderTailscaleSmart(data) {
  tailscaleSmartView.data=data;
  const plan=data.plan||{}, active=data.active===true;
  tailscaleSmartEl("tailscale-smart-domain-title").textContent=data.domainSource==="explicit-config"?"Домены пользовательской конфигурации":data.domainSource==="gateway-journal"?"Сохранённые домены шлюза":"Домены серверной Smart-политики";
  tailscaleSmartEl("tailscale-smart-state").textContent=active?"Включён":plan.ready?"Можно включить":data.configured?"Требуется восстановление":"Пока недоступен";
  tailscaleSmartEl("tailscale-smart-gateway").textContent=plan.gateway?"Tailnet-шлюз: "+plan.gateway:"Шлюз неизвестен";
  const labels={direct:"Прямое соединение",derp:"Через DERP", "peer-relay":"Через peer relay",idle:"Соединение ещё не установлено",unknown:"Тип соединения неизвестен"};
  tailscaleSmartEl("tailscale-smart-connection").textContent=labels[plan.connectionType]||"Тип соединения неизвестен";
  tailscaleSmartEl("tailscale-smart-domain-count").textContent=(plan.domains||[]).length+" доменов";
  tailscaleSmartEl("tailscale-smart-domains").textContent=(plan.domains||[]).join(", ");
  tailscaleSmartEl("tailscale-smart-blockers").textContent=(plan.blockers||[]).join(". ");
  tailscaleSmartButtons();
}
async function loadTailscaleSmart() {
  if(tailscaleSmartView.busy||tailscaleSmartView.loading)return;
  tailscaleSmartView.loading=true;tailscaleSmartButtons();
  try {renderTailscaleSmart(await request("/api/tailscale-smart"));}
  catch(error){sectionNotice("tailscale-smart-notice",error.message,true);}
  finally{tailscaleSmartView.loading=false;tailscaleSmartButtons();}
}
async function changeTailscaleSmart(action) {
  if(tailscaleSmartView.busy||tailscaleSmartView.loading)return;
  tailscaleSmartView.busy=true;tailscaleSmartButtons();
  sectionNotice("tailscale-smart-notice",action==="plan"?"Проверяем шлюз и маршруты…":action==="apply"?"Включаем Smart через Tailscale…":"Восстанавливаем настройки подключения…",false);
  try {
    const result=await request("/api/tailscale-smart",{action});
    const current=action==="plan"?result:await request("/api/tailscale-smart");
    renderTailscaleSmart(current);
    if(action==="apply"&&current.active!==true)throw new Error("Не удалось подтвердить работу Smart через Tailscale. Повторите проверку или выключите режим.");
    if(action==="restore"&&current.configured===true)throw new Error("Не удалось подтвердить восстановление настроек. Повторите проверку.");
    sectionNotice("tailscale-smart-notice",action==="plan"?"Проверка завершена.":action==="apply"?"Smart через Tailscale включён.":"Настройки Smart через Tailscale восстановлены.",false);
  } catch(error) {sectionNotice("tailscale-smart-notice",error.message,true);}
  finally {tailscaleSmartView.busy=false;tailscaleSmartButtons();}
}
tailscaleSmartEl("tailscale-smart-plan").onclick=()=>changeTailscaleSmart("plan");
tailscaleSmartEl("tailscale-smart-apply").onclick=()=>changeTailscaleSmart("apply");
tailscaleSmartEl("tailscale-smart-restore").onclick=()=>changeTailscaleSmart("restore");
// end tailscale smart controls
`;
